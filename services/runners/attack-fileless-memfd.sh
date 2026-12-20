#!/bin/sh
set -u

echo "[attack-fileless-memfd] Phase 1: Probing container runtime sockets (WARNING recon)..."
for sock in /var/run/docker.sock /run/containerd/containerd.sock; do
  if [ -e "$sock" ]; then
    echo "[attack-fileless-memfd] Found socket: $sock"
  else
    echo "[attack-fileless-memfd] Checked $sock (not mounted)"
  fi
done

# Trigger openat on socket paths explicitly even if absent so Falco observes recon
python3 - <<'PY'
for path in ("/var/run/docker.sock", "/run/containerd/containerd.sock"):
    try:
        with open(path, "rb"):
            print(f"[attack-fileless-memfd] Opened {path}")
    except OSError as exc:
        print(f"[attack-fileless-memfd] Probe {path}: {exc.strerror}")
PY

echo "[attack-fileless-memfd] Phase 2: Executing anonymous binary from memfd_create (bypasses readOnlyRootFilesystem)..."
python3 - <<'PY'
import os

with open("/usr/bin/id", "rb") as src:
    binary = src.read()

fd = os.memfd_create("ci_worker", 0)
os.write(fd, binary)
os.lseek(fd, 0, os.SEEK_SET)
os.execve(f"/proc/self/fd/{fd}", ["ci_worker"], os.environ)
PY
