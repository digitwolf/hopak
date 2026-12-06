# Hopak Media Stack (`/opt/media`)

Pre-configured for the **GMKtec NucBox M6** (AMD Ryzen 5 6600H / Radeon 660M iGPU).

## Quick start

```bash
# 1. Verify AMD VA-API hardware acceleration
sudo hopak-appliance gpu-check

# 2. Place media under /srv/media/{movies,tv,music}
# 3. Start Jellyfin
sudo hopak-appliance media up
```

Then open `http://<m6-lan-ip>:8096` from your LAN or over the Hopak mesh.

## Enable Radeon 660M hardware transcoding in Jellyfin

1. Go to **Dashboard → Playback → Transcoding**
2. Set **Hardware acceleration** to **Video Acceleration API (VAAPI)**
3. Set **VA-API Device** to `/dev/dri/renderD128`
4. Enable hardware decoding for H264, HEVC, VP9, AV1, and HEVC 10bit
5. Click **Save**
