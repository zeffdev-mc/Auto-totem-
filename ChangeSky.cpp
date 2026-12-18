// Change sky - etapa 1: observador de pacotes de inventario (nao altera nada).
//
// Hook em NetworkSystem::_sendInternal (mesma assinatura do Packet Pause, ja validada).
// Escreve em kurumi/changesky_log.txt os pacotes que o jogo envia ao servidor, com os
// primeiros bytes em hexadecimal. Objetivo: descobrir como o SEU jogo pede ao servidor
// para mover um item para a offhand (ItemStackRequest), antes de escrever o auto totem.
//
// Nao registra: login, chat, comandos, nem pacotes de movimento (muito frequentes).
#include <pl/Mod.hpp>
#include <pl/ModMenu.hpp>
#include <pl/memory/Hook.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <link.h>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#define KDIR "/storage/emulated/0/Android/media/org.levimc.launcher/kurumi/"

namespace {

// Assinatura de NetworkSystem::_sendInternal (gerada pelo Zaphkiel).
constexpr const char* kSignature =
    "FF 43 02 D1 FD 7B 03 A9 FB ?? ?? F9 FA 67 05 A9 F8 5F 06 A9 F6 57 07 A9 "
    "F4 4F 08 A9 FD C3 00 91 59 D0 3B D5 F3 03 03 AA F4 03 02 AA 28 ?? ?? F9 "
    "F5 03 00 AA F6 03 01 AA";
constexpr std::uintptr_t kExpectedRva = 0xc642bf4;

constexpr const char* kModuleId = "changesky.module";
constexpr int kMaxDumpLines = 400;
constexpr std::size_t kDumpBytes = 96;

using SendFn = void (*)(void*, const void*, const void*, const std::string*);

SendFn gOrig = nullptr;
std::atomic_bool gActive{true};
std::atomic_bool gStop{false};
std::atomic<int> gDumpBudget{kMaxDumpLines};
std::atomic<std::uint8_t> gSeen[1024];
std::chrono::steady_clock::time_point gStart = std::chrono::steady_clock::now();
std::mutex gLogMutex;

void note(const std::string& line) {
    std::lock_guard<std::mutex> lock(gLogMutex);
    if (FILE* f = std::fopen(KDIR "changesky_log.txt", "a")) {
        const double t = std::chrono::duration<double>(std::chrono::steady_clock::now() - gStart).count();
        std::fprintf(f, "[%.1fs] %s\n", t, line.c_str());
        std::fclose(f);
    }
}

std::uint32_t packetIdOf(const std::string& d) {
    std::uint32_t v = 0;
    int shift = 0;
    for (std::size_t i = 0; i < d.size() && i < 5; ++i) {
        const auto b = static_cast<std::uint8_t>(d[i]);
        v |= static_cast<std::uint32_t>(b & 0x7F) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    return v & 0x3FF;
}

// Pacotes que NAO sao registrados (privacidade e ruido).
bool isIgnored(std::uint32_t id) {
    switch (id) {
        case 1:    // Login
        case 3:    // ClientToServerHandshake
        case 9:    // Text (chat)
        case 19:   // MovePlayer
        case 77:   // CommandRequest
        case 115:  // NetworkStackLatency
        case 144:  // PlayerAuthInput
        case 193:  // RequestNetworkSettings
            return true;
        default:
            return false;
    }
}

void observe(const std::string& data) {
    const std::uint32_t id = packetIdOf(data);
    if (id >= 1024) return;
    if (!gSeen[id].exchange(1)) {
        note("primeiro pacote id=" + std::to_string(id) + " len=" + std::to_string(data.size()));
    }
    if (isIgnored(id)) return;
    if (gDumpBudget.fetch_sub(1) <= 0) return;
    char hex[3 * kDumpBytes + 1]{};
    const std::size_t n = std::min(kDumpBytes, data.size());
    for (std::size_t i = 0; i < n; ++i) std::snprintf(hex + i * 3, 4, "%02x ", static_cast<std::uint8_t>(data[i]));
    note("pacote id=" + std::to_string(id) + " len=" + std::to_string(data.size()) + " | " + hex);
}

void detour(void* self, const void* netId, const void* pkt, const std::string* data) {
    if (!gOrig) return;  // janela minuscula logo apos instalar o hook
    if (gActive.load() && data && !data->empty()) observe(*data);
    gOrig(self, netId, pkt, data);
}

// ---- busca por assinatura -------------------------------------------------
std::vector<int> parseSignature(const char* text) {
    std::vector<int> out;
    std::istringstream stream(text);
    std::string token;
    while (stream >> token) {
        if (token == "??" || token == "?") out.push_back(-1);
        else out.push_back(static_cast<int>(std::strtol(token.c_str(), nullptr, 16)));
    }
    return out;
}

struct LibInfo {
    std::uintptr_t base{};
    std::vector<std::pair<const std::uint8_t*, std::size_t>> exec;
};

int phdrCallback(dl_phdr_info* info, std::size_t, void* data) {
    auto* lib = static_cast<LibInfo*>(data);
    if (!info->dlpi_name || !std::strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
    lib->base = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) && (ph.p_flags & PF_R)) {
            lib->exec.emplace_back(reinterpret_cast<const std::uint8_t*>(info->dlpi_addr + ph.p_vaddr),
                                   static_cast<std::size_t>(ph.p_memsz));
        }
    }
    return 1;
}

bool matchAt(const std::uint8_t* p, const std::vector<int>& pat) {
    for (std::size_t i = 0; i < pat.size(); ++i) {
        if (pat[i] >= 0 && p[i] != static_cast<std::uint8_t>(pat[i])) return false;
    }
    return true;
}

const std::uint8_t* scanSegment(const std::uint8_t* begin, std::size_t len, const std::vector<int>& pat) {
    const std::size_t n = pat.size();
    if (n == 0 || pat[0] < 0 || len < n) return nullptr;
    const auto first = static_cast<std::uint8_t>(pat[0]);
    const std::uint8_t* p = begin;
    const std::uint8_t* last = begin + (len - n);
    while (p <= last) {
        p = static_cast<const std::uint8_t*>(std::memchr(p, first, static_cast<std::size_t>(last - p) + 1));
        if (!p) return nullptr;
        if (matchAt(p, pat)) return p;
        ++p;
    }
    return nullptr;
}

const std::uint8_t* findTarget(const LibInfo& lib, const std::vector<int>& pat) {
    const auto* guess = reinterpret_cast<const std::uint8_t*>(lib.base + kExpectedRva);
    for (const auto& seg : lib.exec) {
        if (guess >= seg.first && guess + pat.size() <= seg.first + seg.second && matchAt(guess, pat)) return guess;
    }
    for (const auto& seg : lib.exec) {
        if (const auto* hit = scanSegment(seg.first, seg.second, pat)) return hit;
    }
    return nullptr;
}

}  // namespace

class ChangeSkyMod {
public:
    static ChangeSkyMod& instance() {
        static ChangeSkyMod mod;
        return mod;
    }

    bool load() { return true; }

    bool enable() {
        // Sem descricao de proposito.
        pl::modmenu::ModuleBuilder(kModuleId, "Change sky")
            .modId(ll::mod::NativeMod::current()->getId())
            .defaultEnabled(true)
            .onToggle(onModuleToggle)
            .registerModule();
        gStop.store(false);
        mThread = std::thread([this] { installLoop(); });
        return true;
    }

    bool disable() {
        gStop.store(true);
        gActive.store(false);
        if (mThread.joinable()) mThread.join();
        if (mInstalled) {
            pl::memory::unhook(mTarget, reinterpret_cast<pl::memory::FuncPtr>(&detour));
            mInstalled = false;
        }
        pl::modmenu::unregisterModule(kModuleId);
        return true;
    }

    bool unload() { return true; }

private:
    std::thread mThread;
    bool mInstalled{false};
    pl::memory::FuncPtr mTarget{};

    static void onModuleToggle(std::string_view moduleId, bool enabled) {
        if (moduleId == kModuleId) gActive.store(enabled);
    }

    void installLoop() {
        const auto pattern = parseSignature(kSignature);
        for (int attempt = 0; attempt < 240 && !gStop.load(); ++attempt) {  // ~60 s
            LibInfo lib;
            dl_iterate_phdr(phdrCallback, &lib);
            if (lib.base != 0 && !lib.exec.empty()) {
                const std::uint8_t* target = findTarget(lib, pattern);
                if (!target) {
                    note("ERRO: assinatura nao encontrada (versao do jogo diferente?)");
                    return;
                }
                gOrig = nullptr;
                mTarget = reinterpret_cast<pl::memory::FuncPtr>(const_cast<std::uint8_t*>(target));
                const int rc = pl::memory::hook(mTarget, reinterpret_cast<pl::memory::FuncPtr>(&detour),
                                                reinterpret_cast<pl::memory::FuncPtr*>(&gOrig));
                if (rc == 0) {
                    mInstalled = true;
                    note("hook instalado em base+0x" + [&] {
                        char b[32];
                        std::snprintf(b, sizeof(b), "%lx", static_cast<unsigned long>(reinterpret_cast<std::uintptr_t>(target) - lib.base));
                        return std::string(b);
                    }());
                } else {
                    note("ERRO: falha ao instalar o hook (rc=" + std::to_string(rc) + ")");
                }
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        note("ERRO: libminecraftpe.so nao encontrada");
    }
};

PL_REGISTER_MOD(ChangeSkyMod, ChangeSkyMod::instance())
