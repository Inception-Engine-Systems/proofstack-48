#!/usr/bin/env python3
"""Generate the live-motion 1080p narrated demo video for ProofStack 48.

Drives real headless Chromium via Playwright against the live ProofStack 48
server (`server.py`), capturing real-time interactive canvas animations, Web Crypto
Ed25519 Merkle tamper detection, compensating Saga rollback, and empirical
benchmark drawers, synchronized frame-for-frame with spoken narration.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import wave
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import server as ps_server

CHAPTERS: list[dict[str, str]] = [
    {
        "id": "01_hook_capsule",
        "badge": "01 // CAPABILITY CAPSULE & PARALLEL KAHN DAG",
        "text": (
            "Enterprise AI agents fail when forty-eight MCP tools bloat prompts past "
            "eleven thousand tokens, leave half-finished mutations behind, and emit "
            "unverifiable logs. ProofStack 48 fixes this in sub-millisecond time. "
            "Selecting Healthcare PHI Guard compiles a minimal capsule, cutting "
            "eighty-three point six percent of schema tokens, and fires a parallel "
            "execution graph."
        ),
    },
    {
        "id": "02_merkle_tamper",
        "badge": "02 // ZERO-COPY HANDLES & LIVE MERKLE TAMPER TEST",
        "text": (
            "Step zero offloads forty-two clinical records behind a content-addressed "
            "handle at zero payload tokens. Every step is hashed into a SHA-256 Merkle "
            "tree and signed with Ed25519. Flipping one byte in step two triggers "
            "Web Crypto verification, flagging the exact corrupted leaf and broken "
            "Merkle branch in under two milliseconds. Restoring recovers a valid seal."
        ),
    },
    {
        "id": "03_saga_rollback",
        "badge": "03 // REVERSE-TOPOLOGICAL COMPENSATING SAGA ROLLBACK",
        "text": (
            "When a policy check fails mid-flight after mutating state, ProofStack 48 "
            "prevents orphaned changes. Under Cloud IAM Remediation, injecting a "
            "downstream escalation error rolls back apply policy and stage policy in "
            "strict reverse topological order, restoring a clean baseline and sealing "
            "a signed Saga receipt."
        ),
    },
    {
        "id": "04_benchmarks_cli",
        "badge": "04 // EMPIRICAL BENCHMARKS & OFFLINE PROOF PORTABILITY",
        "text": (
            "Across five enterprise workflows and fifty tamper attacks, ProofStack 48 "
            "saves eighty-four point six percent of schema tokens, reduces twenty-two "
            "thousand intermediate payload tokens to zero, catches one hundred percent "
            "of tampers in half a millisecond, and exports Ed25519 proof bundles "
            "verifiable offline via Python CLI or browser."
        ),
    },
]


def _wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as wf:
        return wf.getnframes() / float(wf.getframerate())


def _synthesize_kokoro_batch(
    chapters: list[dict[str, str]],
    out_dir: Path,
    tts_python: str,
    model_path: str,
    voices_path: str,
    voice: str,
    speed: float,
) -> dict[str, Path]:
    script = """
import json, sys, soundfile as sf, kokoro_onnx
from pathlib import Path
cfg = json.loads(sys.argv[1])
k = kokoro_onnx.Kokoro(cfg["model"], cfg["voices"])
out = {}
for item in cfg["chapters"]:
    samples, sr = k.create(item["text"], voice=cfg["voice"], speed=cfg["speed"], lang="en-us")
    wav_path = str(Path(cfg["out_dir"]) / f"{item['id']}.wav")
    sf.write(wav_path, samples, sr)
    out[item["id"]] = wav_path
print(json.dumps(out))
"""
    payload = json.dumps(
        {
            "model": model_path,
            "voices": voices_path,
            "voice": voice,
            "speed": speed,
            "out_dir": str(out_dir),
            "chapters": chapters,
        }
    )
    res = subprocess.run([tts_python, "-c", script, payload], capture_output=True, text=True, check=True)
    raw = json.loads(res.stdout.strip().splitlines()[-1])
    return {k: Path(v) for k, v in raw.items()}


def _synthesize_fallback_wavs(chapters: list[dict[str, str]], out_dir: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    for ch in chapters:
        wav_path = out_dir / f"{ch['id']}.wav"
        mp3_path = out_dir / f"{ch['id']}.mp3"
        synthesized = False
        try:
            from gtts import gTTS  # type: ignore

            gTTS(ch["text"], lang="en").save(str(mp3_path))
            subprocess.run(
                ["ffmpeg", "-y", "-i", str(mp3_path), "-ar", "24000", "-ac", "1", str(wav_path)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            synthesized = True
        except Exception:
            pass
        if not synthesized and shutil.which("espeak-ng"):
            subprocess.run(["espeak-ng", "-w", str(wav_path), ch["text"]], check=True)
            synthesized = True
        if not synthesized:
            raise RuntimeError("No TTS backend available (pass --kokoro-model or install gTTS / espeak-ng)")
        out[ch["id"]] = wav_path
    return out


def synthesize_narration(
    out_dir: Path,
    tts_python: str | None,
    kokoro_model: str | None,
    kokoro_voices: str | None,
    voice: str,
    speed: float,
) -> tuple[list[dict[str, Any]], Path]:
    """Generate chapter WAV files and build normalized narration track."""
    if kokoro_model and kokoro_voices and Path(kokoro_model).is_file() and Path(kokoro_voices).is_file():
        py_bin = tts_python or sys.executable
        wav_map = _synthesize_kokoro_batch(
            CHAPTERS, out_dir, py_bin, kokoro_model, kokoro_voices, voice, speed
        )
    else:
        wav_map = _synthesize_fallback_wavs(CHAPTERS, out_dir)

    lead_in = 0.45
    gap_between = 0.50
    tail_pad = 1.25

    lead_wav = out_dir / "silence_lead.wav"
    gap_wav = out_dir / "silence_gap.wav"
    tail_wav = out_dir / "silence_tail.wav"
    for p, dur in ((lead_wav, lead_in), (gap_wav, gap_between), (tail_wav, tail_pad)):
        subprocess.run(
            ["ffmpeg", "-y", "-f", "lavfi", "-i", "anullsrc=r=24000:cl=mono", "-t", str(dur), str(p)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    concat_list = out_dir / "audio_concat.txt"
    concat_lines = [f"file '{lead_wav}'"]
    timeline: list[dict[str, Any]] = []
    cursor = lead_in

    for idx, ch in enumerate(CHAPTERS):
        wp = wav_map[ch["id"]]
        dur = _wav_duration(wp)
        pad_after = tail_pad if idx == len(CHAPTERS) - 1 else gap_between
        timeline.append(
            {
                "id": ch["id"],
                "badge": ch["badge"],
                "speech_start": cursor,
                "speech_dur": dur,
                "scene_dur": dur + pad_after + (lead_in if idx == 0 else 0.0),
            }
        )
        concat_lines.append(f"file '{wp}'")
        concat_lines.append(f"file '{tail_wav if idx == len(CHAPTERS) - 1 else gap_wav}'")
        cursor += dur + pad_after

    concat_list.write_text("\n".join(concat_lines) + "\n", encoding="utf-8")
    raw_audio = out_dir / "narration_raw.wav"
    norm_audio = out_dir / "narration_norm.wav"
    subprocess.run(
        ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(concat_list), "-c", "copy", str(raw_audio)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "ffmpeg",
            "-y",
            "-i",
            str(raw_audio),
            "-af",
            "loudnorm=I=-16:TP=-1.5:LRA=11,aformat=sample_fmts=fltp:sample_rates=44100:channel_layouts=stereo",
            str(norm_audio),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return timeline, norm_audio


def _install_demo_overlay(page: Page) -> None:
    page.evaluate(
        """() => {
          if (document.getElementById('__demoOverlay')) return;
          const style = document.createElement('style');
          style.textContent = `
            #__demoCursor {
              position: fixed; left: 960px; top: 540px; width: 22px; height: 22px;
              border-radius: 50%; border: 2.5px solid #38450f;
              background: rgba(56, 69, 15, 0.22);
              box-shadow: 0 3px 12px rgba(24,26,20,0.22);
              transform: translate(-50%, -50%);
              pointer-events: none; z-index: 99999;
              transition: transform 140ms ease, background-color 140ms ease;
            }
            #__demoCursor.clicking {
              transform: translate(-50%, -50%) scale(1.55);
              background: rgba(185, 28, 28, 0.35);
            }
            #__demoChapterPill {
              position: fixed; left: 24px; bottom: 18px; z-index: 99998;
              padding: 8px 14px; border-radius: 999px;
              background: rgba(24, 26, 20, 0.90); color: #f7f6f2;
              border: 1px solid rgba(255,255,255,0.18);
              font-family: 'IBM Plex Mono', monospace; font-size: 12px; font-weight: 600;
              letter-spacing: 0.04em; pointer-events: none;
              box-shadow: 0 8px 24px rgba(0,0,0,0.18);
            }
          `;
          document.head.appendChild(style);
          const cur = document.createElement('div');
          cur.id = '__demoCursor';
          const pill = document.createElement('div');
          pill.id = '__demoChapterPill';
          pill.textContent = '01 // CAPABILITY CAPSULE & PARALLEL KAHN DAG';
          document.body.appendChild(cur);
          document.body.appendChild(pill);
          window.__cursorPos = { x: 960, y: 540 };
        }"""
    )


def _set_chapter_badge(page: Page, text: str) -> None:
    page.evaluate(
        "(txt) => { const p = document.getElementById('__demoChapterPill'); if (p) p.textContent = txt; }",
        text,
    )


class DemoRecorder:
    """Real-time Playwright frame sampler synchronized 1:1 with audio timeline."""

    def __init__(self, page: Page, frames_dir: Path) -> None:
        self.page = page
        self.frames_dir = frames_dir
        self.frames: list[tuple[Path, float]] = []
        self.sim_time = 0.0
        self.last_x = 960.0
        self.last_y = 540.0

    def capture_step(self) -> float:
        t_start = time.perf_counter()
        idx = len(self.frames)
        fp = self.frames_dir / f"frame_{idx:05d}.jpg"
        self.page.screenshot(path=str(fp), type="jpeg", quality=93)
        dt = max(0.033, time.perf_counter() - t_start)
        self.frames.append((fp, dt))
        self.sim_time += dt
        return dt

    def capture_for(self, seconds: float) -> None:
        target = self.sim_time + max(0.04, seconds)
        while self.sim_time < target:
            self.capture_step()

    def capture_until(self, target_time: float) -> None:
        while self.sim_time < target_time:
            self.capture_step()

    def glide_to_and_click(self, selector: str, glide_sec: float = 0.55) -> None:
        loc = self.page.locator(selector).first
        box = loc.bounding_box()
        if not box:
            loc.click()
            return
        tx = box["x"] + box["width"] / 2.0
        ty = box["y"] + box["height"] / 2.0
        steps = max(4, int(glide_sec / 0.07))
        sx, sy = self.last_x, self.last_y
        for s in range(1, steps + 1):
            u = s / steps
            ease = 3 * u * u - 2 * u * u * u
            cx = sx + (tx - sx) * ease
            cy = sy + (ty - sy) * ease
            self.page.evaluate(
                """([x, y]) => {
                  const c = document.getElementById('__demoCursor');
                  if (c) { c.style.left = x + 'px'; c.style.top = y + 'px'; }
                }""",
                [cx, cy],
            )
            self.page.mouse.move(cx, cy)
            self.capture_step()
        self.last_x, self.last_y = tx, ty
        self.page.evaluate(
            "() => { const c = document.getElementById('__demoCursor'); if (c) c.classList.add('clicking'); }"
        )
        loc.click()
        self.capture_for(0.16)
        self.page.evaluate(
            "() => { const c = document.getElementById('__demoCursor'); if (c) c.classList.remove('clicking'); }"
        )

    def write_concat_manifest(self, manifest_path: Path, total_audio_sec: float) -> None:
        raw_total = sum(d for _, d in self.frames)
        scale = total_audio_sec / max(0.001, raw_total)
        lines: list[str] = []
        for fp, dt in self.frames:
            lines.append(f"file '{fp}'")
            lines.append(f"duration {dt * scale:.6f}")
        lines.append(f"file '{self.frames[-1][0]}'")
        manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_demo_video(
    output_path: Path,
    tts_python: str | None = None,
    kokoro_model: str | None = None,
    kokoro_voices: str | None = None,
    voice: str = "am_adam",
    speed: float = 1.12,
) -> Path:
    """Capture live Chromium demo + studio narration into 1080p MP4."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    srv, _ = ps_server.create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        with tempfile.TemporaryDirectory(prefix="ps48_demo_") as tmp:
            tmp_dir = Path(tmp)
            frames_dir = tmp_dir / "frames"
            frames_dir.mkdir(parents=True, exist_ok=True)

            timeline, norm_audio = synthesize_narration(
                tmp_dir, tts_python, kokoro_model, kokoro_voices, voice, speed
            )
            total_audio_sec = _wav_duration(norm_audio)

            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                ctx = browser.new_context(viewport={"width": 1920, "height": 1080})
                page = ctx.new_page()
                page.goto(f"http://127.0.0.1:{port}/?rpc=1", wait_until="networkidle")
                _install_demo_overlay(page)

                rec = DemoRecorder(page, frames_dir)

                # Scene 1: Hook -> Healthcare PHI Capsule -> Execute Parallel Kahn DAG
                s1_end = timeline[0]["scene_dur"]
                _set_chapter_badge(page, timeline[0]["badge"])
                rec.capture_for(2.0)
                rec.glide_to_and_click('[data-scenario="healthcare_phi_export_guard"]', 0.65)
                rec.capture_for(2.2)
                rec.glide_to_and_click("#runPipelineBtn", 0.60)
                rec.capture_until(s1_end)

                # Scene 2: Zero-Copy Handle inspection -> Live 1-Byte Merkle Tamper -> Restore
                s2_start = rec.sim_time
                s2_end = s2_start + timeline[1]["scene_dur"]
                _set_chapter_badge(page, timeline[1]["badge"])
                rec.capture_until(s2_start + 7.5)
                rec.glide_to_and_click("#tamperBtn", 0.65)
                rec.capture_until(s2_end - 4.2)
                rec.glide_to_and_click("#restoreBtn", 0.65)
                rec.capture_until(s2_end)

                # Scene 3: Cloud IAM -> Inject Step 3 Failure -> Reverse-Topological Saga Rollback
                s3_start = rec.sim_time
                s3_end = s3_start + timeline[2]["scene_dur"]
                _set_chapter_badge(page, timeline[2]["badge"])
                rec.capture_until(s3_start + 1.5)
                rec.glide_to_and_click('[data-scenario="cloud_iam_remediation"]', 0.60)
                rec.capture_for(1.2)
                rec.glide_to_and_click("#sagaFailBtn", 0.60)
                rec.capture_until(s3_end)

                # Scene 4: Empirical Benchmarks Drawer -> FinOps Ledger RPC -> Final Verified State
                s4_start = rec.sim_time
                _set_chapter_badge(page, timeline[3]["badge"])
                rec.capture_until(s4_start + 0.8)
                rec.glide_to_and_click("#drawerBtn", 0.60)
                rec.capture_until(s4_start + 10.5)
                rec.glide_to_and_click("#closeDrawerBtn", 0.55)
                rec.glide_to_and_click('[data-scenario="finops_multi_ledger_reconcile"]', 0.55)
                rec.glide_to_and_click("#runPipelineBtn", 0.55)
                rec.capture_until(total_audio_sec)

                manifest = tmp_dir / "frames_concat.txt"
                rec.write_concat_manifest(manifest, total_audio_sec)
                ctx.close()
                browser.close()

            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-f",
                    "concat",
                    "-safe",
                    "0",
                    "-i",
                    str(manifest),
                    "-i",
                    str(norm_audio),
                    "-vf",
                    "fps=30,scale=1920:1080:flags=lanczos,format=yuv420p",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "medium",
                    "-b:v",
                    "1050k",
                    "-minrate",
                    "650k",
                    "-maxrate",
                    "2400k",
                    "-bufsize",
                    "2400k",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "128k",
                    "-ar",
                    "44100",
                    "-ac",
                    "2",
                    "-movflags",
                    "+faststart",
                    "-shortest",
                    str(output_path),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    finally:
        srv.shutdown()

    return output_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ProofStack 48 1080p narrated demo MP4")
    parser.add_argument("--output", default=str(REPO_ROOT / "demo" / "proofstack_48_demo.mp4"))
    parser.add_argument("--tts-python", default=os.environ.get("PROOFSTACK_TTS_PYTHON"))
    parser.add_argument("--kokoro-model", default=os.environ.get("PROOFSTACK_KOKORO_MODEL"))
    parser.add_argument("--kokoro-voices", default=os.environ.get("PROOFSTACK_KOKORO_VOICES"))
    parser.add_argument("--voice", default="am_adam")
    parser.add_argument("--speed", type=float, default=1.12)
    args = parser.parse_args()

    out = generate_demo_video(
        Path(args.output),
        tts_python=args.tts_python,
        kokoro_model=args.kokoro_model,
        kokoro_voices=args.kokoro_voices,
        voice=args.voice,
        speed=args.speed,
    )
    print(f"Generated demo video: {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
