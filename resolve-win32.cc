/* address to module+offset via EnumProcessModulesEx */

#include "resolve.h"

#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

int resolveAddr(int pid, uint64_t addr, char* buf, size_t sz)
{
	HANDLE p;
	HMODULE mods[1024];
	DWORD need;
	MODULEINFO mi;
	char name[MAX_PATH];
	unsigned int i, n;
	uint64_t base;
	char* s;

	p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
		FALSE, (DWORD)pid);
	if (!p) goto raw;

	if (!EnumProcessModulesEx(p, mods, sizeof(mods), &need,
		LIST_MODULES_ALL)) {
		CloseHandle(p);
		goto raw;
	}

	n = need / sizeof(HMODULE);

	for (i = 0; i < n; i++) {
		if (!GetModuleInformation(p, mods[i], &mi, sizeof(mi)))
			continue;

		base = (uint64_t)(uintptr_t)mi.lpBaseOfDll;

		if (addr >= base && addr < base + mi.SizeOfImage) {
			GetModuleFileNameExA(p, mods[i], name, sizeof(name));

			s = strrchr(name, '\\');
			if (s)
				snprintf(buf, sz, "%s+0x%llx", s + 1, (unsigned long long)(addr - base));
			else
				snprintf(buf, sz, "%s+0x%llx", name, (unsigned long long)(addr - base));

			CloseHandle(p);

			return 0;
		}
	}
	CloseHandle(p);

raw:
	snprintf(buf, sz, "0x%llx", (unsigned long long)addr);
	return -1;
}
