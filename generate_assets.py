"""Generate crisp anti-aliased ServerPanel app icon (ICO + PNG)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


def create_icon(size: int = 512) -> Image.Image:
    """Render a sleek modern squircle icon with indigo-cyan gradient and server glyph."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Draw gradient background into a mask
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    g_draw = ImageDraw.Draw(grad)
    # Deep indigo (#1D4ED8) -> Electric blue (#3B82F6) -> Cyan accent (#06B6D4)
    for y in range(size):
        t = y / (size - 1)
        r = int(29 + (6 - 29) * t)
        g = int(78 + (182 - 78) * t)
        b = int(216 + (212 - 216) * t)
        g_draw.line([(0, y), (size, y)], fill=(r, g, b, 255))

    mask = Image.new("L", (size, size), 0)
    m_draw = ImageDraw.Draw(mask)
    pad = int(size * 0.06)
    radius = int(size * 0.24)
    m_draw.rounded_rectangle([pad, pad, size - pad, size - pad], radius=radius, fill=255)
    img.paste(grad, (0, 0), mask)

    # Subtle inner dark glass overlay for depth
    overlay = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    o_draw = ImageDraw.Draw(overlay)
    inner_pad = int(size * 0.10)
    o_draw.rounded_rectangle(
        [inner_pad, inner_pad, size - inner_pad, size - inner_pad],
        radius=int(size * 0.20),
        fill=(11, 14, 20, 175),
        outline=(255, 255, 255, 45),
        width=max(2, size // 128),
    )
    img = Image.alpha_composite(img, overlay)
    draw = ImageDraw.Draw(img)

    # Draw 3 minimalist server rack bars with glowing status dots
    bar_w = int(size * 0.52)
    bar_h = int(size * 0.115)
    bar_x = (size - bar_w) // 2
    start_y = int(size * 0.26)
    gap = int(size * 0.065)
    bar_r = int(bar_h * 0.35)

    dot_colors = [
        (16, 185, 129, 255),   # Emerald online
        (56, 189, 248, 255),   # Sky blue active
        (129, 140, 248, 255),  # Indigo
    ]

    for i in range(3):
        y0 = start_y + i * (bar_h + gap)
        y1 = y0 + bar_h
        draw.rounded_rectangle(
            [bar_x, y0, bar_x + bar_w, y1],
            radius=bar_r,
            fill=(248, 250, 252, 235),
        )
        # Status LED dot on left of bar
        dot_r = int(bar_h * 0.24)
        dot_cx = bar_x + int(bar_h * 0.55)
        dot_cy = (y0 + y1) // 2
        draw.ellipse(
            [dot_cx - dot_r, dot_cy - dot_r, dot_cx + dot_r, dot_cy + dot_r],
            fill=dot_colors[i],
        )
        # Subtle ventilation line on right of bar
        line_x0 = bar_x + int(bar_w * 0.42)
        line_x1 = bar_x + int(bar_w * 0.86)
        line_h = max(3, int(bar_h * 0.16))
        draw.rounded_rectangle(
            [line_x0, dot_cy - line_h // 2, line_x1, dot_cy + line_h // 2],
            radius=line_h // 2,
            fill=(148, 163, 184, 180),
        )

    return img


def main() -> None:
    assets_dir = Path(__file__).resolve().parent / "assets"
    assets_dir.mkdir(exist_ok=True)

    icon_512 = create_icon(512)
    logo_64 = icon_512.resize((64, 64), Image.Resampling.LANCZOS)
    logo_64.save(assets_dir / "logo.png", format="PNG")

    icon_512.save(
        assets_dir / "icon.ico",
        format="ICO",
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
    )
    print(f"Generated assets in {assets_dir}")


if __name__ == "__main__":
    main()
