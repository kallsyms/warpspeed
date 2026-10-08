// Signals, recorded and replayed: deliveries after syscalls and at arbitrary instructions,
// restarted syscalls, faults, and a forked child's SIGCHLD.
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static void catch_signal(int sig, void (*handler)(int), int flags) {
    struct sigaction sa = {0};
    sa.sa_handler = handler;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
}

static volatile sig_atomic_t usr1;
static void on_usr1(int sig) { usr1 = sig; }

// Where the loop was when the alarm went off depends on timing when recording.
static volatile unsigned long spins;
static volatile unsigned long spins_at_alarm;
static volatile sig_atomic_t alarmed;
static void on_alarm(int sig) {
    (void)sig;
    spins_at_alarm = spins;
    alarmed = 1;
}

static void arm(long usec) {
    struct itimerval timer = {.it_value = {.tv_sec = usec / 1000000, .tv_usec = usec % 1000000}};
    setitimer(ITIMER_REAL, &timer, NULL);
}

static volatile sig_atomic_t children;
static void on_chld(int sig) {
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        children++;
    }
}

static sigjmp_buf segv_jump;
static void on_segv(int sig) {
    (void)sig;
    siglongjmp(segv_jump, 1);
}

int main(void) {
    catch_signal(SIGUSR1, on_usr1, 0);
    kill(getpid(), SIGUSR1);
    printf("kill: caught %d\n", (int)usr1);

    catch_signal(SIGALRM, on_alarm, 0);
    arm(20000);
    while (!alarmed) {
        spins++;
    }
    printf("alarm in a loop: at spin %lu\n", spins_at_alarm);

    // A read the alarm interrupts, made again (SA_RESTART) until the child writes.
    alarmed = 0;
    catch_signal(SIGALRM, on_alarm, SA_RESTART);
    int fds[2];
    pipe(fds);
    pid_t writer = fork();
    if (writer == 0) {
        usleep(200000);
        write(fds[1], "x", 1);
        _exit(0);
    }
    close(fds[1]);
    arm(20000);
    char c = 0;
    ssize_t n = read(fds[0], &c, 1);
    waitpid(writer, NULL, 0);
    printf("restarted read: %zd %c, alarmed %d\n", n, c, (int)alarmed);

    // A child's SIGCHLD, waited for in sigsuspend.
    catch_signal(SIGCHLD, on_chld, SA_RESTART);
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGCHLD);
    sigprocmask(SIG_BLOCK, &block, &old);
    pid_t child = fork();
    if (child == 0) {
        _exit(3);
    }
    sigset_t wait_mask = old;
    sigdelset(&wait_mask, SIGCHLD);
    while (children == 0) {
        sigsuspend(&wait_mask);
    }
    sigprocmask(SIG_SETMASK, &old, NULL);
    printf("SIGCHLD: reaped %d\n", (int)children);

    catch_signal(SIGSEGV, on_segv, 0);
    volatile int *gone = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    munmap((void *)gone, 0x4000);
    int jumped = sigsetjmp(segv_jump, 1);
    if (!jumped) {
        *gone = 1;
    }
    printf("SIGSEGV: handled %s\n", jumped ? "yes" : "no");
    return 0;
}
