"""Export the chosen favicon (option 1, 'check') in the files Next.js picks up from app/."""
import sys
from pathlib import Path
from PIL import Image
sys.path.insert(0, str(Path(__file__).parent))
from make_icons import render

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
i16, i32 = render("check", 16), render("check", 32)
# favicon.ico: the hand-drawn 16px art, the 32px art, and 48px (16px art x3), all crisp.
i48 = i16.resize((48, 48), Image.NEAREST)
i32.save(out / "favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48)], append_images=[i16, i48])
# icon.png: large, for browsers and search results that want more pixels.
i32.resize((512, 512), Image.NEAREST).save(out / "icon.png")
# apple-icon.png: iOS home screen. Needs an opaque background; 32px art x5 = 160, centred on 180.
bg = Image.new("RGBA", (180, 180), (247, 243, 236, 255))
big = i32.resize((160, 160), Image.NEAREST)
bg.alpha_composite(big, (10, 10))
bg.convert("RGB").save(out / "apple-icon.png")
print("ok")
