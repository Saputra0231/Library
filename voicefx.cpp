// libvoicefx arm64 - tulis ulang dari perilaku mod VoiceFX 2.0 (brruham)
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>
#include <string.h>
#include <link.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/mman.h>
#define EXPORT extern "C" __attribute__((visibility("default")))

typedef uint32_t DWORD;
typedef void (*DSPPROC)(DWORD, DWORD, void*, DWORD, void*);
typedef DWORD (*RecordStart_t)(DWORD, DWORD, DWORD, void*, void*);
typedef DWORD (*SetDSP_t)(DWORD, DSPPROC, void*, int);

static RecordStart_t origRecordStart;
static SetDSP_t setDSP;
static volatile float g_pitch = 1.0f;
static volatile int g_on = 0;
static int g_chans = 1, g_float = 0, g_pos = 0;
static float g_delay = 0;
enum { RING = 8192, WIN = 2048 };
static float ring[2][RING];

static void logf_(const char* s) {
    FILE* f = fopen("/storage/emulated/0/voicefx_log.txt", "a");
    if (f) { fprintf(f, "%s\n", s); fclose(f); }
}

static float tap(int ch, float d) {
    float p = g_pos - d;
    while (p < 0) p += RING;
    int i = (int)p;
    float fr = p - i;
    return ring[ch][i % RING] * (1 - fr) + ring[ch][(i + 1) % RING] * fr;
}

static void dsp(DWORD, DWORD, void* buf, DWORD len, void*) {
    int16_t* s = (int16_t*)buf;
    float* f = (float*)buf;
    int frames = len / (g_float ? 4 : 2) / g_chans;
    for (int n = 0; n < frames; n++) {
        float d2 = fmodf(g_delay + WIN / 2, WIN);
        float w = 1.0f - fabsf(2.0f * g_delay / WIN - 1.0f);
        for (int c = 0; c < g_chans; c++) {
            int k = n * g_chans + c;
            ring[c][g_pos] = g_float ? f[k] : (float)s[k];
            if (!g_on || fabsf(g_pitch - 1.0f) < 0.01f) continue;
            float out = tap(c, g_delay + 1) * w + tap(c, d2 + 1) * (1 - w);
            if (g_float) f[k] = out;
            else s[k] = (int16_t)(out > 32767 ? 32767 : out < -32768 ? -32768 : out);
        }
        g_pos = (g_pos + 1) % RING;
        g_delay = fmodf(g_delay + 1.0f - g_pitch + WIN, WIN);
    }
}

static DWORD hookRecordStart(DWORD freq, DWORD chans, DWORD flags, void* proc, void* user) {
    DWORD h = origRecordStart(freq, chans, flags, proc, user);
    if (h) {
        g_chans = chans == 2 ? 2 : 1;
        g_float = (flags & 256) != 0; // BASS_SAMPLE_FLOAT
        setDSP(h, dsp, nullptr, 1);
        logf_("[VFX] RecordStart hooked, DSP dipasang");
    }
    return h;
}

// Hook tanpa Dobby: tukar isi variabel BASS_RecordStart milik client
static void* volatile* bassVar = nullptr;
static int patch(struct dl_phdr_info* info, size_t, void*) {
    const char* name = info->dlpi_name ? info->dlpi_name : "";
    if (!strstr(name, "/data/") || strstr(name, "libBASS") || strstr(name, "voicefx")) return 0;
    ElfW(Addr) base = info->dlpi_addr;
    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC)
            dyn = (const ElfW(Dyn)*)(base + info->dlpi_phdr[i].p_vaddr);
    if (!dyn) return 0;
    const char* str = nullptr;
    const ElfW(Sym)* sym = nullptr;
    const ElfW(Rela)* rel[2] = { nullptr, nullptr };
    size_t size[2] = { 0, 0 };
    for (; dyn->d_tag != DT_NULL; dyn++) {
        ElfW(Addr) p = dyn->d_un.d_ptr;
        if (dyn->d_tag == DT_STRTAB) str = (const char*)(base + p);
        if (dyn->d_tag == DT_SYMTAB) sym = (const ElfW(Sym)*)(base + p);
        if (dyn->d_tag == DT_JMPREL) rel[0] = (const ElfW(Rela)*)(base + p);
        if (dyn->d_tag == DT_PLTRELSZ) size[0] = p;
        if (dyn->d_tag == DT_RELA) rel[1] = (const ElfW(Rela)*)(base + p);
        if (dyn->d_tag == DT_RELASZ) size[1] = p;
    }
    if (!str || !sym) return 0;
    for (int t = 0; t < 2; t++) {
        if (!rel[t]) continue;
        for (size_t i = 0; i < size[t] / sizeof(ElfW(Rela)); i++) {
            size_t n = ELF64_R_SYM(rel[t][i].r_info);
            if (!n || strcmp(str + sym[n].st_name, "BASS_RecordStart")) continue;
            const ElfW(Sym)& v = sym[n];
            if (ELF64_ST_TYPE(v.st_info) != STT_OBJECT || v.st_shndx == SHN_UNDEF) continue;
            bassVar = (void* volatile*)(base + v.st_value); // variabel pointer milik client
            logf_("[VFX] variabel BASS_RecordStart ketemu di:");
            logf_(name);
            return 1;
        }
    }
    return 0;
}
static void* scan(void*) {
    bool logged = false;
    for (;;) {
        if (!bassVar) dl_iterate_phdr(patch, nullptr);
        else {
            void* cur = *bassVar;
            // tunggu client selesai mengisi variabelnya, baru ditukar
            if (cur && cur != (void*)hookRecordStart) {
                origRecordStart = (RecordStart_t)cur;
                *bassVar = (void*)hookRecordStart;
                if (!logged) logf_("[VFX] hook terpasang");
                logged = true;
            }
        }
        usleep(bassVar ? 10000 : 200000);
    }
    return nullptr;
}

struct VFXApi {
    void (*set_pitch)(float);
    void (*enable)();
    void (*disable)();
    int (*is_enabled)();
    float (*get_pitch)();
};
static void setPitch(float p) { g_pitch = p < 0.5f ? 0.5f : p > 2.0f ? 2.0f : p; }
static void enable() { g_on = 1; }
static void disable() { g_on = 0; }
static int isEnabled() { return g_on; }
static float getPitch() { return g_pitch; }
EXPORT VFXApi vc_api = { setPitch, enable, disable, isEnabled, getPitch };

EXPORT void* __GetModInfo() {
    static const char* info = "libvoicefx|2.0|VoiceFX simple resample|brruham";
    return (void*)info;
}
EXPORT void OnModPreLoad() { remove("/storage/emulated/0/voicefx_addr.txt"); }
EXPORT void OnModLoad() {
    logf_("[VFX] OnModLoad (arm64)");
    void* bass = dlopen("libBASS.so", RTLD_NOW);
    if (!bass) return logf_("[VFX] ERROR: libBASS");
    origRecordStart = (RecordStart_t)dlsym(bass, "BASS_RecordStart");
    setDSP = (SetDSP_t)dlsym(bass, "BASS_ChannelSetDSP");
    if (!origRecordStart || !setDSP) return logf_("[VFX] ERROR: simbol BASS");
    pthread_t th;
    pthread_create(&th, nullptr, scan, nullptr);
    FILE* f = fopen("/storage/emulated/0/voicefx_addr.txt", "w");
    if (f) { fprintf(f, "%lu\n", (unsigned long)&vc_api); fclose(f); }
    logf_("[VFX] OnModLoad SELESAI!");
}
