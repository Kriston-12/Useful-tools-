#include <sys/mman.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>

int main(int argc, char *argv[]) {
    void *mem1 = mmap(
        NULL,                   // let the kernel choose the address to map the memory
        4096,                   // allocate 4KB of memory
        PROT_READ | PROT_WRITE, // allow read and write access to the memory
        MAP_ANONYMOUS | MAP_SHARED, // private mapping that is not backed by any file, and changes are shared with other processes that map the same memory
        -1,                     // file descriptor, not used for anonymous mapping
        0                   // offset, not used for anonymous mapping
    );
    if (mem1 == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    // Write to the memory
    sprintf(mem1, "This is allocated memory at address %p", mem1);
    printf("Memory content: %s\n", (char *)mem1);

    // Example 2: Map the executable itself into memory (argv[0] is the path to the executable)
    int fd = open(argv[0], O_RDONLY);
    if (fd == -1) {
        perror("open");
        return 1;
    }

    // Get the size of the executable, populate the stat structure with information about the file
    struct stat st;
    if (fstat(fd, &st) == -1) {
        perror("fstat");
        close(fd);
        return 1;
    }

    // Map the executable into memory
    void *mem2 = mmap(
        NULL,                   // let the kernel choose the address to map the memory
        st.st_size,            // size of the executable
        PROT_READ,             // allow read access to the memory
        MAP_PRIVATE,           // private mapping that is not shared with other processes
        fd,                     // file descriptor of the executable
        0                       // offset, start mapping from the beginning of the file
    );

    if (mem2 == MAP_FAILED) {
        perror("mmap");
        close(fd);
        return 1;
    }

    printf("Mapped executable at address %p, size: %ld:\n", mem2, st.st_size);

    // Display first 16 bytes of the mapped executable
    printf("First 16 bytes of the executable: ");
    for (size_t i = 0; i < 16 && i < st.st_size; i++) {
        printf("%02x ", ((unsigned char *)mem2)[i]);
    }
    printf("\n");

    // Unmap the memory
    munmap(mem1, 4096);
    munmap(mem2, st.st_size);
    close(fd);
    return 0;   
}
