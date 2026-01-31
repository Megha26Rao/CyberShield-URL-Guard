"""Generate extension icons (run with: pip install pillow && python generate_icons.py)"""
import os

try:
    from PIL import Image, ImageDraw
except ImportError:
    print("Install pillow: pip install pillow")
    exit(1)

OUT = os.path.join(os.path.dirname(__file__), "..", "extension", "icons")
os.makedirs(OUT, exist_ok=True)

for size in (16, 48, 128):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = size // 8
    d.rounded_rectangle([pad, pad, size - pad, size - pad], radius=size // 6,
                        fill=(59, 130, 246, 255), outline=(37, 99, 235, 255), width=max(1, size // 24))
    # Simple shield shape (triangle)
    cx, cy = size // 2, size // 2
    top = (cx, pad + size // 8)
    left = (pad + size // 6, size - pad - size // 8)
    right = (size - pad - size // 6, size - pad - size // 8)
    d.polygon([top, left, right], fill=(255, 255, 255, 230))
    path = os.path.join(OUT, f"shield-{size}.png")
    img.save(path)
    print(f"Created {path}")
