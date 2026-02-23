/* thread enumeration + GetThreadContext(CONTEXT_DEBUG_REGISTERS) */

#include "scan.h"

#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

int gVerbose = 0;

static void getname(DWORD pid, char* buf, size_t sz)
{
	HANDLE p;
	DWORD n = (DWORD)sz;
	char* s;

	p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

	if (!p || !QueryFullProcessImageNameA(p, 0, buf, &n)) {
		snprintf(buf, sz, "<%lu>", (unsigned long)pid);
		if (p) CloseHandle(p);

		return;
	}
	CloseHandle(p);

	s = strrchr(buf, '\\');
	if (s) memmove(buf, s + 1, strlen(s + 1) + 1);
}

static int probe(DWORD pid, DWORD tid, HitCb cb, void* ctx)
{
	HANDLE th = NULL;
	CONTEXT* c = NULL;
	struct BpHit hit;
	int rc = -1;

	th = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, tid);
	if (!th) goto out;

	if (SuspendThread(th) == (DWORD)-1)
		goto out;

	/* CONTEXT needs 16 byte alignment on x64 */
	c = (CONTEXT*)_aligned_malloc(sizeof(CONTEXT), 16);
	if (!c) goto resume;

	memset(c, 0, sizeof(*c));
	c->ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!GetThreadContext(th, c)) {
		if (gVerbose)
			fprintf(stderr, "  tid %lu: err %lu\n",
				(unsigned long)tid, (unsigned long)GetLastError());
		goto resume;
	}

	if (gVerbose)
		fprintf(stderr, "  tid %lu: DR7=0x%llx\n",
			(unsigned long)tid, (unsigned long long)c->Dr7);

	rc = 0;
	if (!(c->Dr7 & 0xFF))
		goto resume;

	memset(&hit, 0, sizeof(hit));

	hit.pid = (int)pid;
	hit.tid = (int)tid;
	hit.dr[0] = (uint64_t)c->Dr0;  hit.dr[1] = (uint64_t)c->Dr1;
	hit.dr[2] = (uint64_t)c->Dr2;  hit.dr[3] = (uint64_t)c->Dr3;
	hit.dr6 = (uint64_t)c->Dr6;  hit.dr7 = (uint64_t)c->Dr7;

	getname(pid, hit.comm, sizeof(hit.comm));
	rc = 1;

resume:
	ResumeThread(th);

out:
	if (c)  _aligned_free(c);
	if (th) CloseHandle(th);
	if (rc == 1) cb(&hit, ctx);

	return rc;
}

int scanPid(int pid, HitCb cb, void* ctx)
{
	HANDLE snap;
	THREADENTRY32 te;

	snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snap == INVALID_HANDLE_VALUE) return -1;

	te.dwSize = sizeof(te);
	if (!Thread32First(snap, &te)) { CloseHandle(snap); return -1; }

	do {
		if ((int)te.th32OwnerProcessID == pid)
			probe((DWORD)pid, te.th32ThreadID, cb, ctx);
	} while (Thread32Next(snap, &te));

	CloseHandle(snap);

	return 0;
}

int scanSystem(HitCb cb, void* ctx)
{
	HANDLE snap;
	THREADENTRY32 te;
	DWORD self = GetCurrentProcessId();

	snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snap == INVALID_HANDLE_VALUE) return -1;

	te.dwSize = sizeof(te);
	if (!Thread32First(snap, &te)) { CloseHandle(snap); return -1; }

	do {
		if (te.th32OwnerProcessID == self || te.th32OwnerProcessID <= 4)
			continue;
		probe(te.th32OwnerProcessID, te.th32ThreadID, cb, ctx);
	} while (Thread32Next(snap, &te));

	CloseHandle(snap);

	return 0;
}
