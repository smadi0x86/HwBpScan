#pragma once

#ifndef DR_H
#define DR_H

#include <stdint.h>

enum { BpExec = 0, BpWrite = 1, BpIo = 2, BpRw = 3 };

struct Dr7Slot {
	int local;
	int global;
	int cond;
	int len;
};

struct Dr7Decoded {
	struct Dr7Slot slot[4];
	uint64_t raw;
};

void decodeDr7(uint64_t val, struct Dr7Decoded* out);
const char* condStr(int cond);
int bpLenBytes(int rawlen);

#endif
