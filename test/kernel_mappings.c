// Memory the kernel maps for the process, recorded and replayed: a memory object mapped with
// mach_vm_map, memory remapped with mach_vm_remap, and out-of-line memory received in a message.
// Its contents depend on the pid, so replay only matches if it maps what the recording saw.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define SIZE 0x8000

// FNV-1a.
static uint64_t checksum(const void *data, size_t size) {
    const uint8_t *bytes = data;
    uint64_t hash = 0xcbf29ce484222325;
    for (size_t i = 0; i < size; i++) {
        hash = (hash ^ bytes[i]) * 0x100000001b3;
    }
    return hash;
}

typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_ool_descriptor_t data;
} ool_message;

typedef struct {
    ool_message message;
    mach_msg_trailer_t trailer;
} ool_received;

int main(void) {
    mach_port_t self = mach_task_self();

    mach_vm_address_t source = 0;
    if (mach_vm_allocate(self, &source, SIZE, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {
        return 1;
    }
    uint32_t seed = (uint32_t)getpid();
    for (size_t i = 0; i < SIZE / sizeof(uint32_t); i++) {
        ((uint32_t *)source)[i] = seed * 2654435761u + (uint32_t)i;
    }
    uint64_t expected = checksum((void *)source, SIZE);

    // A memory entry for it, mapped again (a mach_vm_map MIG request with an object).
    memory_object_size_t entry_size = SIZE;
    mach_port_t entry = MACH_PORT_NULL;
    kern_return_t kr = mach_make_memory_entry_64(self, &entry_size, source,
                                                 VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
    mach_vm_address_t mapped = 0;
    if (kr == KERN_SUCCESS) {
        kr = mach_vm_map(self, &mapped, SIZE, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE,
                         VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE,
                         VM_INHERIT_NONE);
    }
    printf("memory object: kr %d, same %s\n", kr,
           kr == KERN_SUCCESS && checksum((void *)mapped, SIZE) == expected ? "yes" : "no");

    // Remapped (a copy).
    mach_vm_address_t remapped = 0;
    vm_prot_t cur, max;
    kr = mach_vm_remap(self, &remapped, SIZE, 0, VM_FLAGS_ANYWHERE, self, source, TRUE, &cur, &max,
                       VM_INHERIT_NONE);
    printf("remap: kr %d, same %s\n", kr,
           kr == KERN_SUCCESS && checksum((void *)remapped, SIZE) == expected ? "yes" : "no");

    // Sent to ourselves out of line, which the kernel maps somewhere new on receipt.
    mach_port_t port = MACH_PORT_NULL;
    mach_port_allocate(self, MACH_PORT_RIGHT_RECEIVE, &port);
    mach_port_insert_right(self, port, port, MACH_MSG_TYPE_MAKE_SEND);
    ool_message message = {
        .header = {
            .msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX,
            .msgh_size = sizeof(ool_message),
            .msgh_remote_port = port,
            .msgh_id = 1234,
        },
        .body = {.msgh_descriptor_count = 1},
        .data = {
            .address = (void *)source,
            .size = SIZE,
            .deallocate = FALSE,
            .copy = MACH_MSG_VIRTUAL_COPY,
            .type = MACH_MSG_OOL_DESCRIPTOR,
        },
    };
    kr = mach_msg(&message.header, MACH_SEND_MSG, sizeof(message), 0, MACH_PORT_NULL,
                  MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    ool_received received = {0};
    if (kr == KERN_SUCCESS) {
        kr = mach_msg(&received.message.header, MACH_RCV_MSG, 0, sizeof(received), port,
                      MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    }
    printf("out of line: kr %d, same %s\n", kr,
           kr == KERN_SUCCESS &&
                   checksum(received.message.data.address, received.message.data.size) == expected
               ? "yes"
               : "no");

    printf("checksum %llx\n", (unsigned long long)expected);
    return 0;
}
