#include <jni.h>

#include "ikernel6/image.hpp"

#include <cstdint>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

jstring make_string(JNIEnv* env, const std::string& value) {
    return env->NewStringUTF(value.c_str());
}

const char* arm_name(std::uint32_t subtype) {
    switch (subtype & 0x00ffffffu) {
        case 6u: return "ARMv6";
        case 9u: return "ARMv7";
        case 10u: return "ARMv7f";
        case 11u: return "ARMv7s";
        case 12u: return "ARMv7k";
        default: return "ARM (unknown subtype)";
    }
}

std::string protection_name(std::uint32_t protection) {
    std::string result;
    result += (protection & ikernel6::kVmProtRead) ? 'r' : '-';
    result += (protection & ikernel6::kVmProtWrite) ? 'w' : '-';
    result += (protection & ikernel6::kVmProtExecute) ? 'x' : '-';
    return result;
}

} // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_sys_borissandro23_oldios_NativeRuntime_inspectExecutableNative(
    JNIEnv* env, jclass, jstring java_path) {
    if (java_path == nullptr) {
        return make_string(env, "Путь к файлу не задан.");
    }

    const char* path_chars = env->GetStringUTFChars(java_path, nullptr);
    if (path_chars == nullptr) {
        return nullptr;
    }
    const std::string path(path_chars);
    env->ReleaseStringUTFChars(java_path, path_chars);

    try {
        std::ifstream input(path, std::ios::binary | std::ios::ate);
        if (!input) {
            return make_string(env, "Не удалось открыть временный Mach-O файл.");
        }

        const std::streamoff file_size = input.tellg();
        constexpr std::uint64_t kMaxFileSize = 128ull * 1024ull * 1024ull;
        if (file_size <= 0 ||
            static_cast<std::uint64_t>(file_size) > kMaxFileSize) {
            return make_string(env, "Файл пустой или превышает лимит 128 МБ.");
        }

        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(file_size));
        input.seekg(0, std::ios::beg);
        if (!input.read(reinterpret_cast<char*>(bytes.data()),
                        static_cast<std::streamsize>(bytes.size()))) {
            return make_string(env, "Не удалось полностью прочитать Mach-O файл.");
        }

        ikernel6::LoadedImage image{};
        ikernel6::ImageLoadError error{};
        ikernel6::ImageLoadOptions options{};
        if (!ikernel6::load_armv7_executable(bytes, image, error, options)) {
            return make_string(env, std::string("Mach-O отклонён: ") + error.message);
        }

        std::size_t mapped_bytes = 0;
        for (const auto& segment : image.segments) {
            if (segment.mapped) mapped_bytes += segment.bytes.size();
        }

        std::ostringstream report;
        report << "✓ Mach-O принят загрузчиком ikernel-6\n"
               << "Архитектура: " << arm_name(image.cpu_subtype) << "\n"
               << "Точка входа: 0x" << std::hex << image.entry_address << std::dec << "\n"
               << "Сегментов: " << image.segments.size() << "\n"
               << "Выделено виртуальной памяти: " << mapped_bytes / 1024u << " КБ\n"
               << "Зависимостей dylib: " << image.dependencies.size() << "\n"
               << "Метаданные dyld: " << (image.has_dyld_info ? "есть" : "нет") << "\n\n"
               << "Сегменты:\n";

        for (const auto& segment : image.segments) {
            report << segment.name << "  0x" << std::hex << segment.vm_address
                   << "  " << protection_name(segment.initial_protection)
                   << std::dec << "  " << (segment.mapped ? "mapped" : "reserved")
                   << "\n";
        }

        if (!image.dependencies.empty()) {
            report << "\nЗависимости:\n";
            for (const auto& dependency : image.dependencies) {
                report << dependency << "\n";
            }
        }

        report << "\nНачальные ARM-регистры считаны из thread state. "
               << "Код iOS не запускался. Для запуска нужны dyld, системные вызовы и Mach IPC.";
        return make_string(env, report.str());
    } catch (const std::exception& e) {
        return make_string(env, std::string("Ошибка ikernel-6: ") + e.what());
    } catch (...) {
        return make_string(env, "Неизвестная ошибка нативного загрузчика ikernel-6.");
    }
}
