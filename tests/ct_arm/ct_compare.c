/* Ada Crypto Library 2.0 -- constant time on ARM Cortex-M (make ct-arm)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reads the QEMU log of tests/ct_arm (-d exec,nochain,cpu, one
 * instruction per block) from standard input and compares the two runs of
 * each operation; tools/ct_trace.py prepares the instruction table and
 * prints the result. In C because the log has tens of millions of
 * instructions.
 *
 * Usage: ct_compare TABLE MARK [m3]
 *   TABLE  lines "pc kind cond reg..." (kind: 1 memory, 2 divide,
 *          3 long multiplication; cond: 1 if conditional)
 *   MARK   address of Mark; its argument Id (r0) brackets the runs:
 *          Id mod 10 = 1 starts, 2 ends a run of operation Id / 10.
 * Output, one line per operation:
 *   OP op n1 n2 SAME notes
 *   OP op n1 n2 FLOW index pc1 pc2
 *   OP op n1 n2 VALUE index pc
 *   OP op n1 n2 LENGTH
 *   OP op runs RUNS
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_PC (1u << 20)
#define MAX_OPS 1000

typedef struct { uint8_t kind, cond, n, reg[4]; } info_t;
typedef struct { uint32_t pc; uint32_t v[5]; } entry_t;

static info_t *table;
static uint32_t regs[16], xpsr;
static int m3;

typedef struct {
    entry_t *first;            /* run 1 */
    size_t len1, cap, len2, index;
    int runs, done;
    int status;                /* 0 same, 1 flow, 2 value */
    size_t diff_index;
    uint32_t pc1, pc2;
    unsigned long notes;
} op_t;

static op_t ops[MAX_OPS];
static op_t *current;          /* run in progress */

static void make_entry(uint32_t pc, entry_t *e)
{
    memset(e, 0, sizeof *e);
    e->pc = pc;
    if (pc / 2 < MAX_PC / 2) {
        info_t *i = &table[pc / 2];
        for (int k = 0; k < i->n; k++)
            e->v[k] = regs[i->reg[k]];
        if (i->cond)
            e->v[4] = xpsr >> 28;
    }
}

static void step(uint32_t pc, uint32_t mark)
{
    if (pc == mark) {
        unsigned id = regs[0], op = id / 10, edge = id % 10;
        if (op >= MAX_OPS)
            return;
        if (edge == 1) {
            current = &ops[op];
            current->runs++;
            current->index = 0;
        } else {
            current = NULL;
        }
        return;
    }
    if (!current)
        return;
    entry_t e;
    make_entry(pc, &e);
    if (current->runs == 1) {
        if (current->len1 == current->cap) {
            current->cap = current->cap ? 2 * current->cap : 1 << 16;
            current->first = realloc(current->first, current->cap * sizeof(entry_t));
            if (!current->first) { perror("ct_compare"); exit(2); }
        }
        current->first[current->len1++] = e;
    } else if (current->runs == 2) {
        size_t i = current->index++;
        current->len2 = current->index;
        if (current->done)
            return;
        if (i >= current->len1) {
            current->done = 1;
            return;
        }
        entry_t *a = &current->first[i];
        if (a->pc != e.pc) {
            current->status = 1; current->done = 1;
            current->diff_index = i; current->pc1 = a->pc; current->pc2 = e.pc;
        } else if (memcmp(a->v, e.v, sizeof e.v) != 0) {
            info_t *in = &table[pc / 2];
            if (in->kind == 3 && !m3) {
                current->notes++;
            } else {
                current->status = 2; current->done = 1;
                current->diff_index = i; current->pc1 = pc;
            }
        }
    }
}

static uint32_t hex8(const char *s)
{
    return (uint32_t)strtoul((char[9]){s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0}, NULL, 16);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: ct_compare TABLE MARK [m3]\n");
        return 2;
    }
    m3 = argc > 3 && strcmp(argv[3], "m3") == 0;
    uint32_t mark = (uint32_t)strtoul(argv[2], NULL, 0);
    table = calloc(MAX_PC / 2, sizeof(info_t));
    FILE *t = fopen(argv[1], "r");
    if (!t || !table) { perror("ct_compare"); return 2; }
    unsigned pc, kind, cond, r[4];
    char line[512];
    while (fgets(line, sizeof line, t)) {
        int n = sscanf(line, "%x %u %u %u %u %u %u", &pc, &kind, &cond, &r[0], &r[1], &r[2], &r[3]);
        if (n < 3 || pc / 2 >= MAX_PC / 2)
            continue;
        info_t *i = &table[pc / 2];
        i->kind = kind; i->cond = cond; i->n = n - 3;
        for (int k = 0; k < i->n; k++)
            i->reg[k] = r[k];
    }
    fclose(t);

    static char buf[1 << 16];
    int have = 0;
    uint32_t cur = 0;
    while (fgets(buf, sizeof buf, stdin)) {
        if (buf[0] == 'T') {
            if (have)
                step(cur, mark);
            char *p = strchr(buf, '[');
            char *q = p ? strchr(p, '/') : NULL;
            have = q != NULL;
            if (have)
                cur = (uint32_t)strtoul(q + 1, NULL, 16);
        } else if (buf[0] == 'R' && buf[3] == '=') {
            int base = (buf[1] - '0') * 10 + (buf[2] - '0');
            for (int k = 0; k < 4 && base + k < 16; k++)
                regs[base + k] = hex8(buf + 4 + 13 * k);
        } else if (strncmp(buf, "XPSR=", 5) == 0) {
            xpsr = hex8(buf + 5);
        }
    }
    if (have)
        step(cur, mark);

    for (int op = 0; op < MAX_OPS; op++) {
        op_t *o = &ops[op];
        if (!o->runs)
            continue;
        if (o->runs != 2)
            printf("OP %d %d RUNS\n", op, o->runs);
        else if (o->status == 1)
            printf("OP %d %zu %zu FLOW %zu %x %x\n", op, o->len1, o->len2, o->diff_index, o->pc1, o->pc2);
        else if (o->status == 2)
            printf("OP %d %zu %zu VALUE %zu %x\n", op, o->len1, o->len2, o->diff_index, o->pc1);
        else if (o->len1 != o->len2)
            printf("OP %d %zu %zu LENGTH\n", op, o->len1, o->len2);
        else
            printf("OP %d %zu %zu SAME %lu\n", op, o->len1, o->len2, o->notes);
        free(o->first);
    }
    return 0;
}
