# Ambient audio: shared acoustic environment

**`SHARED_ACOUSTIC_ENVIRONMENT` → `AMBIENT_AUDIO`** is a passive check, inspired by Sound-Proof, that both endpoints hear the same surroundings:
1. Both endpoints record the same agreed time window.
2. They exchange the recordings over the authenticated SST session.
3. Each side compares its own recording with the peer's, with the Python `ambient_audio` tool in this directory.

The similarity score is evidence of a shared acoustic environment, not a distance bound. Each side trusts the peer to send its own recording: the responder gets the requester's recording before sending its own, so a dishonest responder could echo it back. The check assumes two honest endpoints and an attacker who relays between them.

Plan parameters (reference catalog):

```json
{"recording_ms": 3000, "similarity_threshold_milli": 300, "max_lag_ms": 150, "min_power_dbfs": -55}
```

- `recording_ms`: the length of each recording.
- `similarity_threshold_milli`: the score to exceed, in thousandths (300 means 0.3).
- `max_lag_ms`: the largest time shift searched between the two recordings.
- `min_power_dbfs`: recordings quieter than this are not valid.

## Files

| File | What it does | In the library |
|---|---|---|
| `ambient_audio.c/.h` | The protocol and its plan reader. Recording and comparing are passed in. | yes |
| `ambient_audio_device.c/.h` | Records with `arecord` and runs the comparison tool (Linux only). | no, the example compiles it |
| `ambient_audio/` | The Python comparison tool: 1/3-octave band filtering and normalized cross-correlation. See [`ambient_audio/README.md`](ambient_audio/README.md). | no, it runs as a command |

## Dependencies

`arecord` (alsa-utils), Python 3 with numpy and scipy. The device code runs `python3 -m ambient_audio`, so this directory must be on `PYTHONPATH`; set `AMBIENT_AUDIO_CMD` to run the tool another way. See [Ambient audio](../README.md#ambient-audio-arecord-and-the-python-tool).

## Tests

The Python tool's tests, which CI runs in the Unit Test job:

```bash
cd physical/ambient_audio_com   # from the sst-c-api root
python3 -m unittest ambient_audio.tests.test_similarity
```
