# SEFS demo GUI (optional)

A small local web page for showing SEFS in class. It uses only the Python standard library (no pip
install, no internet, no CDN) and calls the existing `build/sefs` command-line tool for every action.

## Start

```bash
cd ~/sefs-group4
make                      # builds build/sefs (once)
python3 gui/app.py        # then open http://localhost:8080 (also from the Windows browser under WSL)
```

Stop it with Ctrl+C. `python3 gui/app.py --port 8090` uses another port.

## What it does

- **SEFS demo tab:** new store (keygen), register, create, write text at a position, read
  position + length, size, integrity check, health check, delete, and "Tamper a chunk". Tamper
  inverts 8 bytes at offset 500 of one chunk file on disk, so the next check fails.
- **Status lights:** green or red for the last integrity check and the last health check, and the
  exact `sefs` command that was run.
- **Store view:** every file in the demo store with its size. The chunks of the selected SEFS file
  are drawn as boxes with arrows. Clicking a chunk shows its first 64 bytes as hex (IV, next name,
  size, ciphertext; layout from `docs/FORMAT.md` section 7).
- **Part B results tab:** the metrics table from `ml/results/metrics.csv` and the four PNG charts.

## Safety

- The demo store is a new temporary directory, created at start and deleted when the server stops.
  The real `store/` is never touched.
- The password typed in the page goes only to `build/sefs` in the `SEFS_PASSWORD` environment
  variable of that one call. It is never on a command line, never written to disk and never logged.
  The command shown in the page says `SEFS_PASSWORD=(hidden)`.
- The server listens on 127.0.0.1 only and answers only requests addressed to localhost. Actions must
  be JSON POSTs, so another website cannot trigger them from your browser.
- Nothing is decrypted by the GUI. `sefs` has no read-only command that prints a file's chunk chain
  (it is in the encrypted meta), so the chain view shows chunk files in the order the GUI saw them
  appear while writing that file. Files created outside the page are listed as "not created through
  this page".

## Test

`bash tests/test_gui.sh` (also run by `make test`) starts the server on a free port, calls every
endpoint once with curl, checks the answers (including that a tampered chunk turns the checks red and
that the password appears in no log, store file or process argument), and stops it.
