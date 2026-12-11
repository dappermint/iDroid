#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Plays a tone on the phone and listens to it on the audio link: the whole way from
# AVAudioEngine through the audio server and the speaker's driver to this machine.
# tests/guest/tone.m has to talk to the audio server, so it runs as a job of the booted
# system: the job is put into the root's launchd cache (the only place this firmware's
# launchd takes jobs from) for one boot, and taken out again.
# Boots the shell target (scripts/boot.sh) and stops it at the end; under a minute.
# Needs scripts/build.sh, scripts/build-audio.sh and scripts/build-guest.sh to have run.
set -e
cd "$(dirname "$0")/.."
IDROID_TARGET=shell
export IDROID_TARGET
. scripts/device.sh
CACHE=$D/root/System/Library/xpc/launchd.plist
dkill
# Refresh the launchd cache to the current prune version before backing it up so scripts/boot.sh
# does not re-prune launchd.plist from .orig (dropping the tone job) and the exit trap restores a
# cache matching the current prune stamp.
adb push -q build/android/ikernel $D/ikernel >/dev/null
scripts/install-dns.sh
scripts/prepare-data.sh >/dev/null
T=$(mktemp -d)
adb pull -q $CACHE "$T/was.plist" >/dev/null
python3 - "$T" <<'EOF'
import plistlib, shutil, sys
t = sys.argv[1]
key = "/System/Library/LaunchDaemons/dev.idroid.tone.plist"
cache = plistlib.load(open(t + "/was.plist", "rb"))
if cache["LaunchDaemons"].pop(key, None) is None:
    shutil.copy(t + "/was.plist", t + "/without.plist")  # as the firmware has it, byte for byte
else:  # left by a run that did not finish
    plistlib.dump(cache, open(t + "/without.plist", "wb"), fmt=plistlib.FMT_BINARY)
cache["LaunchDaemons"][key] = {
    "Label": "dev.idroid.tone", "UserName": "mobile", "RunAtLoad": True, "POSIXSpawnType": "Interactive",
    "ProgramArguments": ["/usr/local/bin/tone", "16", "4", "440"],  # 16 s after it starts: 4 s of 440 Hz
    "StandardOutPath": "/private/var/tmp/tone.log", "StandardErrorPath": "/private/var/tmp/tone.log"}
plistlib.dump(cache, open(t + "/with.plist", "wb"), fmt=plistlib.FMT_BINARY)
EOF
trap 'dkill; adb push -q "$T/without.plist" $CACHE >/dev/null; rm -rf "$T"' EXIT
adb push -q "$T/with.plist" $CACHE >/dev/null
adb shell "mkdir -p $D/root/usr/local/bin; rm -f $D/root/private/var/tmp/tone.log"
adb push -q build/guest/tone $D/root/usr/local/bin/tone >/dev/null
scripts/boot.sh >/dev/null
# The link is up once the audio server is.
i=0
until tools/panel.py listen "$T/tone.wav" 30 >/dev/null 2>&1; do
  i=$((i + 1))
  if [ $i -gt 120 ]; then echo "FAILED  tone: no audio link"; exit 1; fi
  sleep 0.5
done
python3 - "$T/tone.wav" <<'EOF'
import struct, sys, wave
w = wave.open(sys.argv[1])
rate, channels, n = w.getframerate(), w.getnchannels(), w.getnframes()
left = struct.unpack("<%dh" % (n * channels), w.readframes(n))[0::channels]
loud = [i for i, v in enumerate(left) if abs(v) > 200]
if not loud:
    sys.exit("FAILED  tone: silence")
a, b = loud[0], loud[-1]
seconds = (b - a) / rate
# Whole periods between rising zero crossings; one that is not a 440 Hz period is a break
# in the sound (but for the first and last 50 ms, where the phone fades it in and out).
rising = [i for i in range(a + 1, b) if left[i - 1] < 0 <= left[i]]
pitch = (len(rising) - 1) * rate / (rising[-1] - rising[0])
edge = rate // 20
breaks = sum(1 for p, q in zip(rising, rising[1:])
             if a + edge < p and q < b - edge and abs((q - p) - rate / 440) > 3)
ok = 3.8 < seconds < 4.2 and abs(pitch - 440) < 2 and breaks == 0
print("%s  tone: %.2f s at %.1f Hz, %d breaks" % ("ok    " if ok else "FAILED", seconds, pitch, breaks))
sys.exit(0 if ok else 1)
EOF
