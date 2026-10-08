// A guest that forks: the child isn't recorded, and replay gets the recorded pid without forking.
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    int fds[2];
    pipe(fds);
    pid_t pid = fork();
    if (pid == 0) {
        write(fds[1], "hi", 2);
        _exit(7);
    }
    char buf[3] = {0};
    read(fds[0], buf, 2);
    int status;
    waitpid(pid, &status, 0);
    printf("child said %s, exited %d, pid recorded: %s\n", buf, WEXITSTATUS(status),
           pid > 0 ? "yes" : "no");
    return 0;
}
