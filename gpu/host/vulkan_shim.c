// SPDX-License-Identifier: GPL-3.0-or-later

// libidroid_vulkan.so: the Vulkan loader of a gpu-host given --driver DIR (gpu-host.cpp,
// use_driver), where the device's own driver is below metal2vulkan's floor (Adreno 740's
// Qualcomm driver has no shaderInt64) and DIR holds one that is not (Mesa's Turnip).
//
// Its soname is libvulkan.so.1, the first name metal2vulkan's runtime opens the loader by, so
// once gpu-host has loaded it (and the library's compile helpers have it preloaded, LD_PRELOAD)
// it is the loader the runtime finds. Its one function, vkGetInstanceProcAddr, opens at its first
// call the system's own loader through libadrenotools, which has that loader take the driver in
// IDROID_VULKAN_DRIVER_DIR (libvulkan_freedreno.so, or IDROID_VULKAN_DRIVER_NAME) in place of the
// vendor's, with its hooks from IDROID_VULKAN_HOOK_DIR (the package's native library directory),
// and hands every call to it. The system's loader stays the one that presents: Android's
// swapchain is the loader's, over the driver's VK_ANDROID_native_buffer. Where adrenotools opens
// nothing, the system's loader with the vendor's driver, as without --driver.
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include <adrenotools/driver.h>

typedef void (*VoidFunction)(void);
typedef VoidFunction (*GetInstanceProcAddr)(void* instance, const char* name);

static GetInstanceProcAddr target;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void open_loader(void) {
    const char* dir = getenv("IDROID_VULKAN_DRIVER_DIR");
    const char* hooks = getenv("IDROID_VULKAN_HOOK_DIR");
    const char* name = getenv("IDROID_VULKAN_DRIVER_NAME");
    if (!name) name = "libvulkan_freedreno.so";
    void* loader = NULL;
    if (dir && hooks)
        loader = adrenotools_open_libvulkan(RTLD_NOW, ADRENOTOOLS_DRIVER_CUSTOM, NULL, hooks, dir,
                                            name, NULL, NULL);
    if (loader) {
        fprintf(stderr, "libidroid_vulkan: the driver %s%s\n", dir, name);
    } else {
        fprintf(stderr, "libidroid_vulkan: no driver %s%s: the system's\n", dir ? dir : "", name);
        loader = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    }
    if (loader) target = (GetInstanceProcAddr)dlsym(loader, "vkGetInstanceProcAddr");
}

__attribute__((visibility("default"))) VoidFunction vkGetInstanceProcAddr(void* instance,
                                                                          const char* name) {
    pthread_once(&once, open_loader);
    return target ? target(instance, name) : NULL;
}
