"""Programmatic multi-resolution Windows .ico generator for Local DNS Sinkhole Utility.

Draws a Deep Void-Graphite (#0C0E12) & Cyber Ice / Cyber Crimson (#38BDF8 / #F43F5E)
DNS shield-funnel badge icon at 256x256 and exports 16, 32, 48, and 256 px layers
to assets/app_icon.ico.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

BG_VOID = (12, 14, 18, 255)          # #0C0E12 Deep Void-Graphite
SURFACE = (21, 25, 33, 255)          # #151921 Elevated Panel
BORDER = (38, 45, 59, 255)           # #262D3B Structural Border
CYBER_ICE = (56, 189, 248, 255)      # #38BDF8 Cyber Ice (Allowed / Active)
CYBER_CRIMSON = (244, 63, 94, 255)   # #F43F5E Cyber Crimson (Sinkholed)
WHITE = (248, 250, 252, 255)         # #F8FAFC Primary Highlight


def render_badge(size: int = 256) -> Image.Image:
    """Render the DNS shield-funnel badge on an RGBA canvas with supersampling."""
    scale = 2
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer rounded square background in Deep Void-Graphite
    pad = int(s * 0.04)
    radius = int(s * 0.20)
    draw.rounded_rectangle(
        [pad, pad, s - pad, s - pad],
        radius=radius,
        fill=BG_VOID,
        outline=BORDER,
        width=max(2, int(s * 0.02)),
    )

    # Subtle inner elevated shield silhouette
    cx = s // 2
    shield_pts = [
        (cx, int(s * 0.13)),
        (int(s * 0.82), int(s * 0.24)),
        (int(s * 0.78), int(s * 0.60)),
        (cx, int(s * 0.88)),
        (int(s * 0.22), int(s * 0.60)),
        (int(s * 0.18), int(s * 0.24)),
    ]
    draw.polygon(shield_pts, fill=SURFACE)
    draw.line(
        shield_pts + [shield_pts[0]],
        fill=CYBER_ICE,
        width=max(3, int(s * 0.028)),
        joint="curve",
    )

    # Funnel / Sinkhole geometry inside the shield
    # Top intake ring (Cyber Ice - incoming DNS queries)
    draw.polygon(
        [
            (int(s * 0.30), int(s * 0.33)),
            (int(s * 0.70), int(s * 0.33)),
            (int(s * 0.56), int(s * 0.56)),
            (int(s * 0.44), int(s * 0.56)),
        ],
        fill=CYBER_ICE,
    )

    # Sinkhole stem (Cyber Crimson - blocked/dropped traffic)
    draw.polygon(
        [
            (int(s * 0.45), int(s * 0.58)),
            (int(s * 0.55), int(s * 0.58)),
            (int(s * 0.55), int(s * 0.73)),
            (int(s * 0.45), int(s * 0.77)),
        ],
        fill=CYBER_CRIMSON,
    )

    # Crimson block-slash accent across the right intake corner
    dot_r = int(s * 0.085)
    bx, by = int(s * 0.72), int(s * 0.72)
    draw.ellipse(
        [bx - dot_r, by - dot_r, bx + dot_r, by + dot_r],
        fill=CYBER_CRIMSON,
        outline=BG_VOID,
        width=max(2, int(s * 0.018)),
    )
    # White minus/block bar inside crimson badge
    bar_w = int(dot_r * 0.55)
    bar_h = max(2, int(dot_r * 0.18))
    draw.rounded_rectangle(
        [bx - bar_w, by - bar_h, bx + bar_w, by + bar_h],
        radius=bar_h,
        fill=WHITE,
    )

    # Three crisp DNS query dots above the funnel
    q_r = int(s * 0.026)
    for fx in (0.38, 0.50, 0.62):
        qx, qy = int(s * fx), int(s * 0.25)
        draw.ellipse([qx - q_r, qy - q_r, qx + q_r, qy + q_r], fill=WHITE)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_icon(output_path: Path | None = None) -> Path:
    """Generate assets/app_icon.ico with 16, 32, 48, and 256 px layers."""
    if output_path is None:
        project_root = Path(__file__).resolve().parent.parent
        output_path = project_root / "assets" / "app_icon.ico"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    base_img = render_badge(256)
    sizes = [(16, 16), (32, 32), (48, 48), (256, 256)]
    base_img.save(output_path, format="ICO", sizes=sizes)
    return output_path


if __name__ == "__main__":
    saved = generate_icon()
    print(f"Generated icon: {saved} ({saved.stat().st_size} bytes)")
