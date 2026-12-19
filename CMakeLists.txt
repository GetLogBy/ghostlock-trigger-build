cmake_minimum_required(VERSION 3.22)

# Android NDK toolchain - path supplied by ANDROID_NDK_HOME (set in CI).
if(NOT DEFINED ENV{ANDROID_NDK_HOME})
  message(FATAL_ERROR "ANDROID_NDK_HOME is not set")
endif()
set(CMAKE_TOOLCHAIN_FILE "$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake"
    CACHE PATH "" FORCE)

# Real ABI is arm64-v8a (the upstream file showed a redacted value).
set(ANDROID_ABI      "arm64-v8a"  CACHE STRING "" FORCE)
set(ANDROID_PLATFORM "android-26" CACHE STRING "" FORCE)
set(ANDROID_STL      "none"       CACHE STRING "" FORCE)

project(futex_trigger C)
set(CMAKE_C_STANDARD 11)

add_executable(trigger trigger.c)
target_compile_options(trigger PRIVATE -O1 -Wall -Wextra)
# pthread is part of bionic - no separate link needed on Android.
