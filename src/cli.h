#pragma once

#include <QStringList>

namespace omalanscan {

// Returns true when command-line arguments request a headless CLI command
// (so main() can run with QCoreApplication without needing a display server).
bool isCliInvocation(int argc, char *argv[]);

// Executes headless CLI commands (`scan`, `subnets`, `wol`, `--help`, `--version`).
// Prints output to stdout (human-readable or --json), errors to stderr, and
// returns 0 on success or 1 on failure.
int runCli(const QStringList &args, const QString &version);

} // namespace omalanscan
