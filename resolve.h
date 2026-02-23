#pragma once

#ifndef RESOLVE_H
#define RESOLVE_H

#include <stddef.h>
#include <stdint.h>

int resolveAddr(int pid, uint64_t addr, char* buf, size_t sz);

#endif
