#pragma once

#ifndef SCAN_H
#define SCAN_H

#include <stdint.h>

#define COMM_MAX 256

struct BpHit {
	int pid;
	int tid;
	char comm[COMM_MAX];
	uint64_t dr[4];
	uint64_t dr6;
	uint64_t dr7;
};

typedef void (*HitCb)(const struct BpHit* hit, void* ctx);

int scanSystem(HitCb cb, void* ctx);
int scanPid(int pid, HitCb cb, void* ctx);

#endif
