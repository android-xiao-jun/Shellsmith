#define _GNU_SOURCE
#include <jni.h>
#include <android/dlext.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* 仅借助系统链接器加载已认证的完整 ELF；不实现重定位或私有命名空间操作。 */
JNIEXPORT void JNICALL
Java_dev_mocika_shield_memory_NativeBootstrap_load(JNIEnv* env, jclass cls,
                                                  jstring name, jbyteArray image) {
    (void)cls;
    int fd = -1;
    void* mapping = MAP_FAILED;
    jsize size = 0;
    const char* library = NULL;
    if (!name || !image) goto failed;
    size = (*env)->GetArrayLength(env, image);
    if (size <= 0 || size > 32 * 1024 * 1024) goto failed;
    library = (*env)->GetStringUTFChars(env, name, NULL);
    if (!library) goto failed;
    size_t length = 0;
    for (; library[length]; length++) {
        unsigned char c = library[length];
        if (length >= 255 || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+')) goto failed;
    }
    if (length < 7) goto failed;
    static atomic_uint sequence;
    char label[64];
    snprintf(label, sizeof(label), "ss-native-%u", atomic_fetch_add(&sequence, 1));
    fd = syscall(__NR_memfd_create, label, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) goto failed;
    if (ftruncate(fd, size) < 0) goto failed;
    mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (mapping == MAP_FAILED) goto failed;
    /* 直接复制到 memfd，避免分块栈缓冲和 write；不固定 Java 堆，不跨 JNI 持有数组指针。 */
    (*env)->GetByteArrayRegion(env, image, 0, size, (jbyte*)mapping);
    if ((*env)->ExceptionCheck(env)) goto failed;
    if (munmap(mapping, size) < 0) goto failed;
    mapping = MAP_FAILED;
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW) < 0) goto failed;
    android_dlextinfo info = {0};
    info.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    info.library_fd = fd;
    /* ponytail: 引用保留到进程退出，与应用加载器同寿命；可卸载插件需单独的句柄所有权协议。 */
    if (!android_dlopen_ext(library, RTLD_NOW | RTLD_LOCAL, &info)) goto failed;
    close(fd);
    (*env)->ReleaseStringUTFChars(env, name, library);
    return;
failed:
    if (mapping != MAP_FAILED) munmap(mapping, size);
    if (fd >= 0) close(fd);
    if (library) (*env)->ReleaseStringUTFChars(env, name, library);
    if (!(*env)->ExceptionCheck(env)) {
        jclass error = (*env)->FindClass(env, "java/lang/SecurityException");
        if (error) (*env)->ThrowNew(env, error, "N90");
    }
}
