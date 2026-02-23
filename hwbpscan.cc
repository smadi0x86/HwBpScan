/*
 * scan threads for active hardware breakpoints (DR0-DR7)
 *
 * Detects HWBP-based API hooking for EDR bypass.
 * Requires Administrator (SeDebugPrivilege).
 */

#include "dr.h"
#include "resolve.h"
#include "scan.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VER "1.0"
#define FOUND 1
#define ERR   2

struct outctx {
	int json;
	int n;
};

static void jstr(const char* s)
{
	putchar('"');

	for (; *s; s++) {
		if (*s == '"' || *s == '\\') putchar('\\');
		putchar(*s);
	}

	putchar('"');
}

static void tableRow(const struct BpHit* h)
{
	struct Dr7Decoded d;
	char sym[256];
	int i;

	decodeDr7(h->dr7, &d);
	for (i = 0; i < 4; i++) {
		if (!d.slot[i].local && !d.slot[i].global)
			continue;
		resolveAddr(h->pid, h->dr[i], sym, sizeof(sym));
		printf("%-8d %-8d %-24.24s DR%d  0x%-16llx %-5s %d  %s\n",
			h->pid, h->tid, h->comm, i,
			(unsigned long long)h->dr[i], condStr(d.slot[i].cond),
			bpLenBytes(d.slot[i].len), sym);
	}
}

static void jsonEntry(const struct BpHit* h)
{
	struct Dr7Decoded d;
	char sym[256];
	int i, sep = 0;

	decodeDr7(h->dr7, &d);

	printf("{\n");
	printf("\"pid\": %d,\n", h->pid);
	printf("\"tid\": %d,\n", h->tid);
	printf("\"process\": "); jstr(h->comm); printf(",\n");
	printf("\"dr6\": \"0x%llx\",\n", (unsigned long long)h->dr6);
	printf("\"dr7\": \"0x%llx\",\n", (unsigned long long)h->dr7);
	printf("\"bp\": [\n");

	for (i = 0; i < 4; i++) {
		if (!d.slot[i].local && !d.slot[i].global)
			continue;

		resolveAddr(h->pid, h->dr[i], sym, sizeof(sym));

		if (sep) printf(",\n");
		sep = 1;

		printf("{\n");
		printf("\"dr\": %d,\n", i);
		printf("\"addr\": \"0x%llx\",\n", (unsigned long long)h->dr[i]);
		printf("\"cond\": \"%s\",\n", condStr(d.slot[i].cond));
		printf("\"len\": %d,\n", bpLenBytes(d.slot[i].len));
		printf("\"sym\": "); jstr(sym); printf("\n");
		printf("}");
	}

	printf("\n]\n}");
}

static void onHit(const struct BpHit* h, void* arg)
{
	struct outctx* o = (struct outctx*)arg;

	if (o->json) {
		if (o->n) printf(",\n");
		jsonEntry(h);
	}
	else {
		if (!o->n)
			printf("%-8s %-8s %-24s %-4s %-18s %-5s %s  %s\n",
				"PID", "TID", "PROCESS", "DR",
				"ADDRESS", "COND", "LEN", "SYMBOL");
		tableRow(h);
	}
	o->n++;
}

static int elevate(void)
{
	HANDLE tok;
	TOKEN_PRIVILEGES tp;
	LUID luid;

	if (!OpenProcessToken(GetCurrentProcess(),
		TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
		return -1;
	if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
		CloseHandle(tok);
		return -1;
	}

	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

	AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);

	CloseHandle(tok);

	return 0;
}

static int isAdmin(void)
{
	HANDLE tok;
	TOKEN_ELEVATION te;
	DWORD sz = sizeof(te);
	BOOL ok = FALSE;

	if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
		GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &sz);
		ok = te.TokenIsElevated;
		CloseHandle(tok);
	}
	return ok;
}

int main(int argc, char** argv)
{
	struct outctx o = { 0 };
	int i, pid = -1, rc;
	extern int gVerbose;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-p") && i + 1 < argc)
			pid = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-j"))
			o.json = 1;
		else if (!strcmp(argv[i], "-v"))
			gVerbose = 1;
		else {
			fprintf(stderr,
				"hwbpscan v" VER "\n"
				"usage: hwbpscan [-p pid] [-j] [-v]\n"
				"exit:  0=clean 1=found 2=error\n");

			if (!strcmp(argv[i], "-h"))
				return EXIT_SUCCESS;
			return ERR;
		}
	}

	if (!isAdmin()) {
		fprintf(stderr, "hwbpscan: need admin privileges\n");
		return ERR;
	}
	elevate();

	if (o.json) printf("[\n");

	if (pid > 0)
		rc = scanPid(pid, onHit, &o);
	else
		rc = scanSystem(onHit, &o);

	if (rc == -1) {
		fprintf(stderr, "hwbpscan: scan failed\n");
		return ERR;
	}

	if (o.json)
		printf("\n]\n");
	else if (!o.n)
		printf("No active hardware breakpoints found.\n");

	if (o.n)
		return FOUND;

	return EXIT_SUCCESS;
}
