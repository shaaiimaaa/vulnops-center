"""Assemble the VulnOps Center demo video from OBS takes with ffmpeg.

Each segment = (source file, start, end, title shown at the top, subtitle shown at the bottom).
A title card opens the video and an end card closes it. Output: MP4 1080p, H.264.

Usage:  python montage_build.py            (edit SEGMENTS, TITLE_CARD and END_CARD below first)
Needs:  ffmpeg on the PATH. Set FONT to a .ttf file present on your machine.
"""
import os
import subprocess
import sys
import tempfile

FONT = os.environ.get("FONT", "C:/Windows/Fonts/arial.ttf" if os.name == "nt" else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
OUT = "vulnops-center-demo.mp4"
W, H, FPS = 1920, 1080, 30

TITLE_CARD = ("VulnOps Center", "De la détection à la clôture vérifiée · Metasploitable 2", 4)
END_CARD = ("VulnOps Center", "Prénom Nom · Projet · Établissement", 4)

# (fichier, début, fin, titre en haut, sous-titre en bas) ; temps en secondes ou "mm:ss"
SEGMENTS = [
    ("scene1.mkv", "0:02", "0:20", "1 · Tableau de bord", "VulnOps Center centralise les résultats des scanners."),
    ("scene2.mkv", "0:01", "0:30", "2 · Analyse du risque", "Vraisemblance × impact : la porte dérobée sort en P1."),
    ("scene3.mkv", "0:01", "0:18", "3 · Assignation", "Le SOC assigne le ticket, échéance 7 jours."),
    ("scene4.mkv", "0:01", "0:50", "4 · Correction", "Avant : port 1524 ouvert. Après : fermé."),
    ("scene5.mkv", "0:01", "0:15", "5 · Correction déclarée", "Le technicien déclare la correction."),
    ("scene6.mkv", "0:01", "0:25", "6 · Rescan OpenVAS", "Le rescan confirme : non détecté."),
    ("scene7.mkv", "0:01", "0:18", "7 · Vérification", "Le SOC vérifie la preuve et clôture le ticket."),
    ("scene8.mkv", "0:01", "0:15", "8 · Boucle fermée", "Détection, analyse, correction, vérification."),
]


def esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace(":", "\\:").replace("'", "\u2019").replace("%", "\\%")


def font() -> str:
    return FONT.replace(":", "\\:") if os.name == "nt" else FONT


def run(cmd):
    print(" ".join(cmd[:6]), "...")
    subprocess.run(cmd, check=True)


def card(path, title, subtitle, seconds):
    vf = (f"drawtext=fontfile='{font()}':text='{esc(title)}':fontsize=96:fontcolor=0x0f172a:x=(w-tw)/2:y=h/2-110,"
          f"drawtext=fontfile='{font()}':text='{esc(subtitle)}':fontsize=40:fontcolor=0x64748b:x=(w-tw)/2:y=h/2+20")
    run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", f"color=c=0xf4f6fa:s={W}x{H}:r={FPS}:d={seconds}",
         "-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo", "-shortest", "-vf", vf,
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ar", "48000", "-ac", "2", path])


def segment(path, src, start, end, title, subtitle):
    vf = (f"scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2,fps={FPS},"
          f"drawbox=x=0:y=0:w=iw:h=70:color=0x0f172a@0.85:t=fill,"
          f"drawtext=fontfile='{font()}':text='{esc(title)}':fontsize=38:fontcolor=white:x=40:y=16,"
          f"drawbox=x=0:y=ih-90:w=iw:h=90:color=0x0f172a@0.75:t=fill,"
          f"drawtext=fontfile='{font()}':text='{esc(subtitle)}':fontsize=36:fontcolor=white:x=(w-tw)/2:y=h-62")
    audio = ["-map", "0:a:0"] if has_audio(src) else ["-map", "1:a"]
    run(["ffmpeg", "-y", "-loglevel", "error", "-ss", str(start), "-to", str(end), "-i", src,
         "-f", "lavfi", "-i", "anullsrc=r=48000:cl=stereo",
         "-filter_complex", f"[0:v]{vf}[v]", "-map", "[v]", *audio, "-shortest",
         "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ar", "48000", "-ac", "2", path])


def has_audio(src) -> bool:
    out = subprocess.run(["ffprobe", "-v", "error", "-select_streams", "a", "-show_entries", "stream=index",
                          "-of", "csv=p=0", src], capture_output=True, text=True).stdout
    return bool(out.strip())


def main():
    missing = [s[0] for s in SEGMENTS if not os.path.exists(s[0])]
    if missing:
        sys.exit(f"Fichiers introuvables : {', '.join(missing)}")
    with tempfile.TemporaryDirectory() as tmp:
        parts = [os.path.join(tmp, "00-title.mp4")]
        card(parts[0], *TITLE_CARD)
        for i, (src, start, end, title, subtitle) in enumerate(SEGMENTS, 1):
            parts.append(os.path.join(tmp, f"{i:02d}.mp4"))
            segment(parts[-1], src, start, end, title, subtitle)
        parts.append(os.path.join(tmp, "99-end.mp4"))
        card(parts[-1], *END_CARD)
        inputs = sum((["-i", p] for p in parts), [])
        streams = "".join(f"[{i}:v][{i}:a]" for i in range(len(parts)))
        run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex",
             f"{streams}concat=n={len(parts)}:v=1:a=1[v][a]", "-map", "[v]", "-map", "[a]",
             "-c:v", "libx264", "-crf", "20", "-preset", "slow", "-pix_fmt", "yuv420p",
             "-c:a", "aac", "-movflags", "+faststart", OUT])
    print("Vidéo prête :", OUT)


if __name__ == "__main__":
    main()
