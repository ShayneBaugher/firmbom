#include <fcntl.h>
#include <stdio.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <iterator>
#include <libsnapshot/cow_writer.h>
using namespace android::snapshot;
static std::vector<char> rd(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return std::vector<char>((std::istreambuf_iterator<char>(f)), {});
}
int main(int argc, char** argv) {
    if (argc < 6) { fprintf(stderr, "usage: cowmake version comp factor out script\n"); return 2; }
    int version = atoi(argv[1]);
    CowOptions o;
    o.compression = argv[2];
    o.compression_factor = atoi(argv[3]);
    o.num_compress_threads = 0;
    if (version == 3) { o.op_count_max = 4096; }
    android::base::unique_fd fd(open(argv[4], O_RDWR | O_CREAT | O_TRUNC, 0644));
    auto w = CreateCowWriter(version, o, std::move(fd));
    if (!w) { fprintf(stderr, "no writer\n"); return 1; }
    std::ifstream sc(argv[5]);
    std::string line;
    while (std::getline(sc, line)) {
        std::istringstream is(line);
        std::string c; is >> c;
        bool ok = true;
        if (c == "raw") { uint64_t b; std::string f; is >> b >> f; auto d = rd(f); ok = w->AddRawBlocks(b, d.data(), d.size()); }
        else if (c == "copy") { uint64_t n, o2, k; is >> n >> o2 >> k; ok = w->AddCopy(n, o2, k); }
        else if (c == "zero") { uint64_t b, k; is >> b >> k; ok = w->AddZeroBlocks(b, k); }
        else if (c == "xor") { uint32_t b, ob; uint16_t off; std::string f; is >> b >> f >> ob >> off; auto d = rd(f); ok = w->AddXorBlocks(b, d.data(), d.size(), ob, off); }
        else if (c == "label") { uint64_t l; is >> l; ok = w->AddLabel(l); }
        else if (c == "seq") { std::vector<uint32_t> v; uint32_t x; while (is >> x) v.push_back(x); ok = w->AddSequenceData(v.size(), v.data()); }
        if (!ok) { fprintf(stderr, "failed: %s\n", line.c_str()); return 1; }
    }
    if (!w->Finalize()) { fprintf(stderr, "finalize failed\n"); return 1; }
    return 0;
}