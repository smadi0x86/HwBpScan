/* Intel SDM Vol 3B 17.2.4 DR7 decode */

#include "dr.h"
#include <string.h>

void decodeDr7(uint64_t val, struct Dr7Decoded* out)
{
	int i;

	memset(out, 0, sizeof(*out));

	out->raw = val;

	for (i = 0; i < 4; i++) {
		out->slot[i].local = (int)((val >> (i * 2)) & 1);
		out->slot[i].global = (int)((val >> (i * 2 + 1)) & 1);
		out->slot[i].cond = (int)((val >> (16 + i * 4)) & 3);
		out->slot[i].len = (int)((val >> (18 + i * 4)) & 3);
	}
}

const char* condStr(int c)
{
	const char* t[] = { "exec", "write", "io", "rw" };

	return (c >= 0 && c <= 3) ? t[c] : "?";
}

int bpLenBytes(int raw)
{
	const int t[] = { 1, 2, 8, 4 };

	return (raw >= 0 && raw <= 3) ? t[raw] : 0;
}
