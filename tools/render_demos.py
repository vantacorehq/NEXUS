#!/usr/bin/env python3
"""Render deterministic animated README demonstrations for NEXUS.

Requires Pillow. Output is written to assets/demos/*.gif.
"""
from __future__ import annotations

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets" / "demos"
OUT.mkdir(parents=True, exist_ok=True)
SIZE = (960, 540)
W, H = SIZE

BG = (8, 13, 23)
GRID = (14, 23, 36)
PANEL = (15, 24, 39)
BORDER = (37, 53, 75)
WHITE = (225, 235, 248)
MUTED = (127, 148, 174)
CYAN = (67, 215, 238)
PURPLE = (154, 119, 255)
GREEN = (70, 226, 161)
RED = (255, 104, 119)
AMBER = (255, 194, 91)

FONT_REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    path = FONT_BOLD if bold else FONT_REG
    try:
        return ImageFont.truetype(path, size)
    except OSError:
        return ImageFont.load_default()


def rounded(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int],
            fill: tuple[int, int, int], outline: tuple[int, int, int] | None = None,
            radius: int = 16, width: int = 2) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def frame_base(title: str, subtitle: str) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    image = Image.new("RGB", SIZE, BG)
    draw = ImageDraw.Draw(image)
    for x in range(0, W, 32):
        draw.line((x, 0, x, H), fill=GRID, width=1)
    for y in range(0, H, 32):
        draw.line((0, y, W, y), fill=GRID, width=1)
    draw.text((48, 30), "NEXUS  /  LIVE SYSTEM TRACE", font=font(16, True), fill=CYAN)
    draw.text((48, 70), title, font=font(34, True), fill=WHITE)
    draw.text((50, 120), subtitle, font=font(17), fill=MUTED)
    rounded(draw, (804, 32, 916, 64), (34, 31, 17), (126, 94, 40), 16)
    draw.ellipse((816, 43, 828, 55), fill=AMBER)
    draw.text((838, 39), "TRACE DEMO", font=font(12, True), fill=AMBER)
    return image, draw


def finish(frames: list[Image.Image], filename: str) -> None:
    # A shared adaptive palette keeps the GIF compact and visually consistent.
    palette = frames[0].quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    indexed = [frame.quantize(palette=palette) for frame in frames]
    indexed[0].save(
        OUT / filename,
        save_all=True,
        append_images=indexed[1:],
        duration=100,
        loop=0,
        optimize=True,
        disposal=1,
    )


def event_fabric() -> None:
    frames = []
    nodes = [("INGEST", 70), ("VALIDATE", 250), ("POLICY", 430), ("RISK", 610), ("LEDGER", 790)]
    colors = [CYAN, CYAN, PURPLE, AMBER, GREEN]
    for tick in range(32):
        image, draw = frame_base(
            "Event fabric / end-to-end trace",
            "Illustrative event path through validation, policy, risk, and evidence.",
        )
        y = 285
        for index, ((label, x), color) in enumerate(zip(nodes, colors)):
            rounded(draw, (x, y - 38, x + 140, y + 38), PANEL, BORDER, 13)
            draw.text((x + 14, y - 10), label, font=font(17, True), fill=WHITE)
            draw.ellipse((x + 112, y - 9, x + 128, y + 7), fill=color)
            if index < len(nodes) - 1:
                draw.line((x + 140, y, x + 180, y), fill=(49, 77, 105), width=4)
        for index in range(4):
            x = 220 + index * 180 + ((tick * 11 + index * 29) % 180)
            draw.ellipse((x - 7, y - 7, x + 7, y + 7), fill=CYAN, outline=WHITE, width=1)
        rounded(draw, (48, 390, 912, 490), PANEL, BORDER, 16)
        draw.text((76, 410), "TRACE ID", font=font(13, True), fill=MUTED)
        draw.text((76, 438), "evt_01JNX8A4", font=font(20, True), fill=WHITE)
        draw.text((360, 410), "TENANT", font=font(13, True), fill=MUTED)
        draw.text((360, 438), "acme-prod", font=font(20, True), fill=WHITE)
        draw.text((630, 410), "PIPELINE LATENCY", font=font(13, True), fill=MUTED)
        draw.text((630, 438), f"{18 + (tick % 5) * 2} ms", font=font(20, True), fill=GREEN)
        draw.text((48, 510), "ILLUSTRATIVE TRACE   •   NOT LIVE TELEMETRY   •   EVENT CONTRACT",
                  font=font(12, True), fill=MUTED)
        frames.append(image)
    finish(frames, "event-fabric.gif")


def policy_risk() -> None:
    frames = []
    values = [22, 28, 35, 43, 51, 58, 64, 68, 72, 67, 61, 54, 48, 42, 36, 31]
    for tick in range(32):
        score = values[(tick // 2) % len(values)]
        allow = score < 50
        image, draw = frame_base(
            "Policy control / explainable risk",
            "Illustrative signal values; decisions come from explicit policy rules.",
        )
        rounded(draw, (48, 175, 590, 455), PANEL, BORDER, 18)
        draw.text((78, 205), "RISK SCORE", font=font(14, True), fill=MUTED)
        draw.text((78, 238), str(score), font=font(68, True), fill=RED if score >= 50 else AMBER)
        draw.text((190, 280), "/ 100", font=font(20), fill=MUTED)
        rounded(draw, (78, 330, 550, 350), (31, 44, 62), radius=10)
        rounded(draw, (78, 330, 78 + int(472 * score / 100), 350),
                RED if score >= 50 else AMBER, radius=10)
        signals = [
            ("Actor attribution", True),
            ("Source provenance", score < 50),
            ("Cost threshold", True),
            ("Action allowlist", score < 70),
        ]
        for index, (label, ok) in enumerate(signals):
            y = 370 + index * 21
            draw.ellipse((82, y, 94, y + 12), fill=GREEN if ok else RED)
            draw.text((106, y - 3), label, font=font(14), fill=WHITE)
            draw.text((480, y - 3), "PASS" if ok else "REVIEW",
                      font=font(11, True), fill=GREEN if ok else RED)
        rounded(draw, (630, 175, 912, 455), PANEL, BORDER, 18)
        draw.text((658, 208), "POLICY DECISION", font=font(14, True), fill=MUTED)
        rounded(draw, (658, 250, 884, 310),
                (13, 48, 43) if allow else (53, 24, 34),
                GREEN if allow else RED, 12)
        draw.text((685, 267), "ALLOW" if allow else "DENY",
                  font=font(26, True), fill=GREEN if allow else RED)
        draw.text((658, 345), "POLICY VERSION", font=font(12, True), fill=MUTED)
        draw.text((658, 370), "production-1.4", font=font(17, True), fill=WHITE)
        draw.text((658, 405), "REASON CODE", font=font(12, True), fill=MUTED)
        draw.text((658, 428), "signals_clear" if allow else "risk_threshold",
                  font=font(14), fill=GREEN if allow else AMBER)
        draw.text((48, 510), "ILLUSTRATIVE SIGNALS   •   VERSIONED POLICY   •   REASON-CODED DECISIONS",
                  font=font(12, True), fill=MUTED)
        frames.append(image)
    finish(frames, "policy-risk.gif")


def evidence_ledger() -> None:
    frames = []
    labels = ["GENESIS", "RECORD 001", "RECORD 002", "RECORD 003"]
    hashes = ["00000000", "a91f3c8d", "5d21e7b4", "c8a44f19"]
    for tick in range(32):
        active = (tick // 4) % 4
        image, draw = frame_base(
            "Evidence ledger / integrity verification",
            "Illustrative hashes show how each record links to its predecessor.",
        )
        rounded(draw, (48, 175, 912, 455), PANEL, BORDER, 18)
        draw.text((78, 205), "APPEND-ONLY EVIDENCE CHAIN", font=font(14, True), fill=MUTED)
        for index, (label, digest) in enumerate(zip(labels, hashes)):
            x = 78 + index * 214
            color = GREEN if index <= active else CYAN
            rounded(draw, (x, 270, x + 176, 365),
                    (13, 35, 39) if index <= active else (19, 30, 46),
                    color if index <= active else BORDER, 12)
            draw.text((x + 14, 292), label, font=font(13, True), fill=color)
            draw.text((x + 14, 325), digest, font=font(18, True), fill=WHITE)
            if index < 3:
                draw.line((x + 176, 317, x + 214, 317),
                          fill=color if index < active else BORDER, width=4)
                dot_x = x + 176 + ((tick * 8) % 38)
                draw.ellipse((dot_x - 5, 312, dot_x + 5, 322), fill=color)
        rounded(draw, (78, 390, 882, 430), (12, 38, 34), (36, 105, 85), 10)
        draw.ellipse((100, 401, 118, 419), fill=GREEN)
        draw.text((134, 398), "CHAIN INTEGRITY VERIFIED", font=font(16, True), fill=GREEN)
        draw.text((700, 401), "4 / 4 RECORDS", font=font(13, True), fill=WHITE)
        draw.text((48, 510), "ILLUSTRATIVE HASHES   •   PREVIOUS-HASH LINK   •   PAYLOAD RECOMPUTATION",
                  font=font(12, True), fill=MUTED)
        frames.append(image)
    finish(frames, "evidence-ledger.gif")


if __name__ == "__main__":
    event_fabric()
    policy_risk()
    evidence_ledger()
    for path in sorted(OUT.glob("*.gif")):
        print(f"{path.relative_to(ROOT)}: {path.stat().st_size:,} bytes")
