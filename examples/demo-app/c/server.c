#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void run_diagnostic(const char *host)
{
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    system(cmd);
}

int main(int argc, char **argv)
{
    char name[32];
    char line[128];

    run_diagnostic(getenv("TARGET_HOST"));
    strcpy(name, argv[1]);

    if (fgets(line, sizeof(line), stdin) != NULL) {
        printf(line);
        printf("%s\n", line);
    }

    FILE *f = fopen(argv[2], "r");
    if (f)
        fclose(f);
    return 0;
}
