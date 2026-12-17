#include <fcntl.h>
#include <stdio.h>
#include <vector>
#include <openssl/sha.h>
#include <libsnapshot/cow_reader.h>
using namespace android::snapshot;
int main(int argc, char** argv) {
    android::base::unique_fd fd(open(argv[1], O_RDONLY));
    CowReader r;
    if (!r.Parse(std::move(fd))) { fprintf(stderr, "parse failed\n"); return 1; }
    auto& h = r.GetHeader();
    printf("header block_size=%u\n", h.block_size);
    auto it = r.GetOpIter(false);
    uint32_t bs = h.block_size;
    while (!it->AtEnd()) {
        const CowOperation* op = it->Get();
        printf("op type=%d new_block=%llu data_length=%u cbits=%d", (int)op->type(), (unsigned long long)op->new_block, op->data_length, (int)op->compression_bits());
        if (op->type() == kCowReplaceOp || op->type() == kCowXorOp) {
            std::vector<uint8_t> buf(1 << 20);
            ssize_t n = r.ReadData(op, buf.data(), buf.size());
            unsigned char d[32]; SHA256(buf.data(), n > 0 ? n : 0, d);
            printf(" read=%zd sha=", n);
            for (int i = 0; i < 32; i++) printf("%02x", d[i]);
        }
        uint64_t so;
        if (r.GetSourceOffset(op, &so)) printf(" srcoff=%llu", (unsigned long long)so);
        printf("\n");
        it->Next();
    }
    return 0;
}