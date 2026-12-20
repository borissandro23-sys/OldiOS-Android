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
Java_sys_borissandro23_oldios_NativeRuntime_inspectDylibNative(
    JNIEnv* env, jclass, jstring java_path) {
    if (java_path == nullptr) return make_string(env, "Путь не задан.");
    const char* chars = env->GetStringUTFChars(java_path, nullptr);
    if (chars == nullptr) return nullptr;
    const std::string path(chars);
    env->ReleaseStringUTFChars(java_path, chars);
    std::ifstream input(path, std::ios::binary);
    std::uint8_t header[28]{};
    if (!input.read(reinterpret_cast<char*>(header), sizeof(header)))
        return make_string(env, "файл короче заголовка Mach-O");
    const auto u32 = [&](std::size_t offset) -> std::uint32_t {
        return static_cast<std::uint32_t>(header[offset]) |
            (static_cast<std::uint32_t>(header[offset + 1]) << 8u) |
            (static_cast<std::uint32_t>(header[offset + 2]) << 16u) |
            (static_cast<std::uint32_t>(header[offset + 3]) << 24u);
    };
    if (u32(0) != 0xfeedfaceu) return make_string(env, "не 32-битный little-endian Mach-O");
    if (u32(4) != 12u) return make_string(env, "Mach-O не для ARM");
    if (u32(12) != 6u) return make_string(env, "тип файла не MH_DYLIB");
    const auto subtype = u32(8) & 0x00ffffffu;
    const char* arch = subtype == 6u ? "ARMv6" : subtype == 9u ? "ARMv7" : "ARM (неизвестный subtype)";
    return make_string(env, std::string("OK · MH_DYLIB · ") + arch);
}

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
        options.allow_dylinker_inspection = true;
        options.allow_dylib_inspection = true;
        if (!ikernel6::load_armv7_executable(bytes, image, error, options)) {
            return make_string(env, std::string("Mach-O отклонён: ") + error.message);
        }

        std::size_t mapped_bytes = 0;
        for (const auto& segment : image.segments) {
            if (segment.mapped) mapped_bytes += segment.bytes.size();
        }

        std::ostringstream report;
        report << "✓ Mach-O принят загрузчиком ikernel-6\n"
               << "Тип образа: "
               << (image.file_type == 7u ? "MH_DYLINKER (inspection-only)" :
                   image.file_type == 6u ? "MH_DYLIB (inspection-only)" : "MH_EXECUTE")
               << "\n"
               << "Архитектура: " << arm_name(image.cpu_subtype) << "\n";
        if (image.has_entry_point) {
            report << "Точка входа: 0x" << std::hex << image.entry_address << std::dec << "\n";
        } else {
            report << "Точка входа: не задана (для проверки структуры не требуется)\n";
        }
        report << "Сегментов: " << image.segments.size() << "\n"
               << "Выделено виртуальной памяти: " << mapped_bytes / 1024u << " КБ\n"
               << "Зависимостей dylib: " << image.dependencies.size() << "\n"
               << "Метаданные dyld: " << (image.has_dyld_info ? "есть" : "нет") << "\n"
               << "Rebase-записей: " << image.rebase_actions.size() << "\n"
               << "Bind-записей: " << image.bind_actions.size() << "\n"
               << "Weak-bind-записей: " << image.weak_bind_actions.size() << "\n"
               << "Lazy-bind-записей: " << image.lazy_bind_actions.size() << "\n\n"
               << "АУДИТ LOAD COMMANDS\n"
               << "LC_THREAD: " << (image.thread_command_count - image.unix_thread_command_count) << "\n"
               << "LC_UNIXTHREAD: " << image.unix_thread_command_count << "\n"
               << "LC_MAIN: " << (image.has_lc_main ? "есть" : "нет") << "\n";
        if (image.has_lc_main) {
            report << "LC_MAIN entryoff: 0x" << std::hex << image.main_entryoff
                   << std::dec << "\n"
                   << "LC_MAIN stack size: " << image.main_stack_size << " байт\n";
        }
        report << "Thread-state descriptors: " << image.thread_states.size() << "\n";
        for (std::size_t i = 0; i < image.thread_states.size(); ++i) {
            const auto& state = image.thread_states[i];
            report << "  [" << i << "] "
                   << (state.command == 0x5u ? "LC_UNIXTHREAD" : "LC_THREAD")
                   << " flavor=" << state.flavor
                   << ", words=" << state.word_count;
            if (state.is_arm_thread_state && image.has_initial_context) {
                report << ", ARM PC=0x" << std::hex << image.initial_context.reg(15)
                       << ", SP=0x" << image.initial_context.reg(13) << std::dec;
            }
            report << "\n";
        }
        if (!image.install_name.empty()) {
            report << "LC_ID_DYLIB: " << image.install_name << "\n";
        }
        report << "LC_RPATH entries: " << image.rpaths.size() << "\n";
        for (const auto& rpath : image.rpaths) {
            report << "  " << rpath << "\n";
        }
        report << "\nСегменты:\n";

        for (const auto& segment : image.segments) {
            report << segment.name << "  0x" << std::hex << segment.vm_address
                   << "  vmsize=0x" << segment.vm_size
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

        report << "\n";
        if (image.has_initial_context) {
            report << "Начальные ARM-регистры считаны из thread state.\n";
            if (image.file_type == 7u) {
                const std::uint32_t pc = image.initial_context.reg(15);
                const std::uint32_t lookup_pc = image.initial_context.thumb_state()
                    ? (pc & ~1u) : pc;
                report << "ARM_THREAD_STATE PC: 0x" << std::hex << pc << std::dec << "\n"
                       << "PC совпадает с точкой входа: "
                       << (pc == image.entry_address ? "да" : "нет") << "\n";
                bool text_found = false;
                bool pc_in_text = false;
                for (const auto& segment : image.segments) {
                    if (segment.name != "__TEXT") continue;
                    text_found = true;
                    const std::uint64_t text_end =
                        static_cast<std::uint64_t>(segment.vm_address) + segment.vm_size;
                    pc_in_text = segment.mapped &&
                        (segment.initial_protection & ikernel6::kVmProtExecute) != 0 &&
                        lookup_pc >= segment.vm_address &&
                        static_cast<std::uint64_t>(lookup_pc) < text_end;
                    report << "__TEXT: [0x" << std::hex << segment.vm_address
                           << ", 0x" << text_end << "), vmsize=0x"
                           << segment.vm_size << std::dec << "\n";
                    break;
                }
                report << "PC внутри исполняемого __TEXT: "
                       << (text_found && pc_in_text ? "да" : "нет") << "\n";
            }
        } else {
            report << "ARM thread state отсутствует; контекст не создавался.\n";
        }
        report << "Код iOS не запускался. ";
        if (image.file_type == 7u) {
            report << "MH_DYLINKER принят только для структурной проверки.";
        } else {
            report << "Для запуска нужны dyld, системные вызовы и Mach IPC.";
        }
        return make_string(env, report.str());
    } catch (const std::exception& e) {
        return make_string(env, std::string("Ошибка ikernel-6: ") + e.what());
    } catch (...) {
        return make_string(env, "Неизвестная ошибка нативного загрузчика ikernel-6.");
    }
}
