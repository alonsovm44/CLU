#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cmath>
#include <map>
#include <filesystem>
#include <algorithm>

// -------------------------------------------------
// Structures
// -------------------------------------------------

struct SectionInfo {
    std::string name;
    uint32_t size;
    double entropy;
    bool read;
    bool write;
    bool execute;

    uint32_t virtualAddress;
    uint32_t virtualSize;
    uint32_t rawPointer;
};

struct ImportInfo {
    std::string dll;
    std::vector<std::string> functions;
};

struct PEMetadata {
    bool valid = false;
    bool is64 = false;
    uint32_t timestamp = 0;
    uint32_t entryPoint = 0;

    std::vector<SectionInfo> sections;
    std::vector<ImportInfo> imports;
};

// -------------------------------------------------
// Utils
// -------------------------------------------------

std::string escapeJson(const std::string& s) {
    std::string r;
    for (char c : s) {
        if (c == '\"') r += "\\\"";
        else if (c == '\\') r += "\\\\";
        else r += c;
    }
    return r;
}
auto isPrintable = [](const std::string& s) {
    for (char c : s) {
        if (c < 32 || c > 126) return false;
    }
    return !s.empty();
};
// -------------------------------------------------
// Entropy
// -------------------------------------------------

double calculateEntropy(const std::vector<uint8_t>& data) {//shannon entropy
    if (data.empty()) return 0.0;

    std::map<uint8_t, size_t> freq;
    for (uint8_t b : data) freq[b]++;

    double entropy = 0.0;
    for (auto& [_, count] : freq) {
        double p = (double)count / data.size();
        entropy -= p * std::log2(p);
    }
    return entropy;
}

// -------------------------------------------------
// RVA → File offset
// -------------------------------------------------

uint32_t rvaToOffset(uint32_t rva, const std::vector<SectionInfo>& sections) {
    for (const auto& s : sections) {
        uint32_t size = std::max(s.virtualSize, s.size);
        if (rva >= s.virtualAddress &&
            rva < s.virtualAddress + size)
        {
            return (rva - s.virtualAddress) + s.rawPointer;
        }
    }
    return 0;
}

// -------------------------------------------------
// Import table parser
// -------------------------------------------------

void parseImports(std::ifstream& f,
                  PEMetadata& meta,
                  uint32_t importTableRVA,
                  uint32_t importTableSize)
{
    if (importTableRVA == 0 || importTableSize == 0)
        return;

    uint32_t offset = rvaToOffset(importTableRVA, meta.sections);
    if (offset == 0)
        return;

    f.seekg(offset);

    while (true) {
        uint32_t originalFirstThunk = 0;
        uint32_t timeDateStamp = 0;
        uint32_t forwarderChain = 0;
        uint32_t nameRVA = 0;
        uint32_t firstThunk = 0;

        f.read(reinterpret_cast<char*>(&originalFirstThunk), 4);
        f.read(reinterpret_cast<char*>(&timeDateStamp), 4);
        f.read(reinterpret_cast<char*>(&forwarderChain), 4);
        f.read(reinterpret_cast<char*>(&nameRVA), 4);
        f.read(reinterpret_cast<char*>(&firstThunk), 4);

        // Fin de la tabla
        if (!originalFirstThunk && !timeDateStamp &&
            !forwarderChain && !nameRVA && !firstThunk)
            break;

        ImportInfo imp;

        // -------------------------------
        // Leer nombre de la DLL
        // -------------------------------
        uint32_t nameOffset = rvaToOffset(nameRVA, meta.sections);
        if (!nameOffset)
            break;

        auto save = f.tellg();
        f.seekg(nameOffset);
        std::getline(f, imp.dll, '\0');
        f.seekg(save);

        // DLL inválida → abortar descriptor
        if (!isPrintable(imp.dll))
            break;

        // -------------------------------
        // Leer thunks
        // -------------------------------
        uint32_t thunkRVA = originalFirstThunk ? originalFirstThunk : firstThunk;
        uint32_t thunkOffset = rvaToOffset(thunkRVA, meta.sections);
        if (!thunkOffset)
            break;

        f.seekg(thunkOffset);

        int guard = 0;
        while (guard++ < 512) { // límite de seguridad
            if (meta.is64) {
                uint64_t thunk = 0;
                f.read(reinterpret_cast<char*>(&thunk), 8);
                if (thunk == 0)
                    break;

                // Import por nombre
                if ((thunk & 0x8000000000000000ULL) == 0) {
                    uint32_t hintNameRVA = static_cast<uint32_t>(thunk);
                    uint32_t hnOffset = rvaToOffset(hintNameRVA, meta.sections);
                    if (!hnOffset)
                        continue;

                    auto p = f.tellg();
                    f.seekg(hnOffset + 2); // saltar hint

                    std::string fn;
                    std::getline(f, fn, '\0');
                    f.seekg(p);

                    if (isPrintable(fn))
                        imp.functions.push_back(fn);
                }
            } else {
                uint32_t thunk = 0;
                f.read(reinterpret_cast<char*>(&thunk), 4);
                if (thunk == 0)
                    break;

                if ((thunk & 0x80000000) == 0) {
                    uint32_t hintNameRVA = thunk;
                    uint32_t hnOffset = rvaToOffset(hintNameRVA, meta.sections);
                    if (!hnOffset)
                        continue;

                    auto p = f.tellg();
                    f.seekg(hnOffset + 2);

                    std::string fn;
                    std::getline(f, fn, '\0');
                    f.seekg(p);

                    if (isPrintable(fn))
                        imp.functions.push_back(fn);
                }
            }
        }

        // -------------------------------
        // Guardar solo si es válido
        // -------------------------------
        if (!imp.functions.empty())
            meta.imports.push_back(imp);
    }
}

// -------------------------------------------------
// PE parser
// -------------------------------------------------

bool parsePE(const std::string& path, PEMetadata& meta) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;

    uint16_t mz;
    f.read(reinterpret_cast<char*>(&mz), 2);
    if (mz != 0x5A4D) return false;

    f.seekg(0x3C);
    uint32_t peOffset;
    f.read(reinterpret_cast<char*>(&peOffset), 4);

    f.seekg(peOffset);
    uint32_t peSig;
    f.read(reinterpret_cast<char*>(&peSig), 4);
    if (peSig != 0x00004550) return false;

    meta.valid = true;

    uint16_t machine;
uint16_t numSections;
uint32_t timeDateStamp;
uint32_t ptrToSymbols;
uint32_t numSymbols;
uint16_t sizeOfOptionalHeader;
uint16_t characteristics;

f.read(reinterpret_cast<char*>(&machine), 2);
f.read(reinterpret_cast<char*>(&numSections), 2);
f.read(reinterpret_cast<char*>(&timeDateStamp), 4);
f.read(reinterpret_cast<char*>(&ptrToSymbols), 4);
f.read(reinterpret_cast<char*>(&numSymbols), 4);
f.read(reinterpret_cast<char*>(&sizeOfOptionalHeader), 2);
f.read(reinterpret_cast<char*>(&characteristics), 2);

meta.is64 = (machine == 0x8664);
meta.timestamp = timeDateStamp;

    uint32_t optionalHeaderStart = peOffset + 24;

    uint16_t magic;
    f.seekg(optionalHeaderStart);
    f.read(reinterpret_cast<char*>(&magic), 2);

    f.seekg(optionalHeaderStart + 16);
    f.read(reinterpret_cast<char*>(&meta.entryPoint), 4);

    uint32_t dataDirOffset = (magic == 0x20B) ? 112 : 96;

    uint32_t importRVA = 0, importSize = 0;
    f.seekg(optionalHeaderStart + dataDirOffset + 8);
    f.read(reinterpret_cast<char*>(&importRVA), 4);
    f.read(reinterpret_cast<char*>(&importSize), 4);

    f.seekg(optionalHeaderStart + sizeOfOptionalHeader);

    for (int i = 0; i < numSections; ++i) {
        char name[9] = {};
        f.read(name, 8);

        SectionInfo s;
        s.name = name;

        f.read(reinterpret_cast<char*>(&s.virtualSize), 4);
        f.read(reinterpret_cast<char*>(&s.virtualAddress), 4);
        f.read(reinterpret_cast<char*>(&s.size), 4);
        f.read(reinterpret_cast<char*>(&s.rawPointer), 4);

        f.seekg(12, std::ios::cur);

        uint32_t characteristics;
        f.read(reinterpret_cast<char*>(&characteristics), 4);

        s.read    = characteristics & 0x40000000;
        s.write   = characteristics & 0x80000000;
        s.execute = characteristics & 0x20000000;

        std::vector<uint8_t> bytes;
        if (s.size > 0) {
            auto p = f.tellg();
            f.seekg(s.rawPointer);
            bytes.resize(s.size);
            f.read(reinterpret_cast<char*>(bytes.data()), s.size);
            f.seekg(p);
        }

        s.entropy = calculateEntropy(bytes);
        meta.sections.push_back(s);
    }

    parseImports(f, meta, importRVA, importSize);
    return true;
}

// -------------------------------------------------
// JSON export
// -------------------------------------------------

void exportJson(const std::string& exePath,
                const PEMetadata& meta,
                const std::string& outPath)
{
    std::ofstream f(outPath);

    f << "{\n";
    f << "  \"file\": {\n";
    f << "    \"path\": \"" << escapeJson(exePath) << "\",\n";
    f << "    \"valid_pe\": " << (meta.valid ? "true" : "false") << ",\n";
    f << "    \"architecture\": \"" << (meta.is64 ? "x64" : "x86") << "\",\n";
    f << "    \"timestamp\": " << meta.timestamp << ",\n";
    f << "    \"entry_point\": " << meta.entryPoint << "\n";
    f << "  },\n";

    f << "  \"sections\": [\n";
    for (size_t i = 0; i < meta.sections.size(); ++i) {
        const auto& s = meta.sections[i];
        f << "    {\n";
        f << "      \"name\": \"" << escapeJson(s.name) << "\",\n";
        f << "      \"size\": " << s.size << ",\n";
        f << "      \"virtualAddress\": " << s.virtualAddress << ",\n";
        f << "      \"virtualSize\": " << s.virtualSize << ",\n";
        f << "      \"entropy\": " << s.entropy << ",\n";
        f << "      \"flags\": [";
        bool first = true;
        if (s.read)    { f << "\"read\""; first = false; }
        if (s.write)   { f << (first ? "" : ", ") << "\"write\""; first = false; }
        if (s.execute) { f << (first ? "" : ", ") << "\"execute\""; }
        f << "]\n";
        f << "    }" << (i + 1 < meta.sections.size() ? "," : "") << "\n";
    }
    f << "  ],\n";

    f << "  \"imports\": [\n";
    for (size_t i = 0; i < meta.imports.size(); ++i) {
        const auto& imp = meta.imports[i];
        f << "    {\n";
        f << "      \"dll\": \"" << escapeJson(imp.dll) << "\",\n";
        f << "      \"functions\": [";
        for (size_t j = 0; j < imp.functions.size(); ++j) {
            f << "\"" << escapeJson(imp.functions[j]) << "\"";
            if (j + 1 < imp.functions.size()) f << ", ";
        }
        f << "]\n";
        f << "    }" << (i + 1 < meta.imports.size() ? "," : "") << "\n";
    }
    f << "  ]\n";
    f << "}\n";
}

#include <windows.h>
std::filesystem::path getExeDir() {
    char buffer[MAX_PATH];
    GetModuleFileNameA(nullptr, buffer, MAX_PATH);
    return std::filesystem::path(buffer).parent_path();
}

// -------------------------------------------------
// MAIN
// -------------------------------------------------

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage: clu </path/file.exe>\n";
        return 1;
    }

    PEMetadata meta;
    if (!parsePE(argv[1], meta)) {
        std::cout << "Invalid PE file.\n";
        return 1;
    }

auto exeDir = getExeDir();
auto outPath = exeDir / "output.json";

exportJson(argv[1], meta, outPath.string());

std::cout << "Analysis complete → " << outPath << "\n";

    return 0;
}
