/* Runs ByeDPI (MIT, hufrea) inside the Android library instead of a program of its own
 * (ADR-0020). build.py compiles this file together with the pinned sources, where `main` of
 * main.c is called byedpi_main and its call of `run` goes to bydlo_run. So neither the listening
 * socket nor the signal handlers of the program are used. */
#define _GNU_SOURCE
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>

#include "params.h"
#include "proxy.h"

int byedpi_main(int argc, char **argv);

static struct params initial;
static bool saved;
static int listener = -1;

int bydlo_run(const union sockaddr_u *unused)
{
    (void)unused;
    int fd = listener;
    listener = -1;
    /* Closes the socket in every case. */
    return start_event_loop(fd);
}

/* Serves the listening, non-blocking socket `fd` until somebody shuts it down, and closes it.
 * Blocks. The caller never runs two of them at once: ByeDPI keeps its state in globals. */
int bydlo_byedpi(int argc, char **argv, int fd)
{
    /* A program starts with fresh globals, a second run in one process does not. */
    if (!saved) {
        initial = params;
        saved = true;
    }
    params = initial;
    optind = 0;
    listener = fd;

    /* ByeDPI expects to ignore SIGPIPE, but the disposition belongs to the application. */
    sigset_t pipe, before, pending;
    sigemptyset(&pipe);
    sigaddset(&pipe, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe, &before);
    int result = byedpi_main(argc, argv);
    if (!sigismember(&before, SIGPIPE)) {
        sigpending(&pending);
        if (sigismember(&pending, SIGPIPE)) {
            struct timespec now = {0, 0};
            sigtimedwait(&pipe, 0, &now);
        }
    }
    pthread_sigmask(SIG_SETMASK, &before, 0);

    if (listener >= 0) {
        /* The options were refused before the server started. */
        close(listener);
        listener = -1;
    }
    return result;
}
