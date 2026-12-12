# JellyLooter v4.1.0 Release Notes

**See more before you download, find things faster, and a layout that works on your phone.**

Just update the container. All servers, settings, sync mappings and your Pro license carry over.

---

## 🆕 What's new

### 🎬 Details window
- Click any poster for a Jellyfin-style details window: backdrop, description, cast, genres, video/audio/subtitle info, seasons and an IMDb link
- Buttons for **Download**, **Download N missing**, **Get better quality**, **Browse episodes** and **Never sync**. The buttons and badges on the posters themselves are unchanged
- Shows you partly have say **"You have 23 of 24 episodes"**, and each season shows "✓ All 8" or "7 of 8"
- ✕, Esc or your phone's Back button closes it

### 🔎 Filters & sorting
- **Things I have:** hide what you have, hide it unless theirs is better, only what you have, or only better quality than yours
- **Quality:** 4K, 1080p, HDR, Dolby Vision
- **Genre:** the remote server's own Jellyfin genres
- **🆕 Newest added:** sort any library by when things arrived (shows by their latest episode); posters show "today", "3d ago" and so on
- Your sort and filters are remembered

### 🔄 Sync
- **🔍 Re-check What I Have** rescans your library and compares it with the remote one without downloading anything. It replaces "Sync Duplicate Media", which re-downloaded everything you already had
- Both Sync buttons show a **progress bar** with **Cancel**; cancelling removes everything that sync queued that hasn't started
- Sync Media skips anything already in your download queue, and "Download N missing" asks before queueing

### 📱 Phones & foldables
- Bottom tab bar (Browse, Downloads, History, Sync, Settings), always visible
- ☰ slide-out menu with servers, libraries, stats and analytics
- Settings and other windows fill the screen; your phone's Back button closes windows and menus

### 💾 Storage circle
- Under Download Analytics: how full the drive behind `/storage` is, with free and total space. Amber at 80%, red at 90%

## 🚀 Fixes & improvements
- A movie could be saved inside the container instead of your storage folder when Radarr reported a full path - fixed
- Two shows with episode files of the same name no longer block each other in the queue
- Cancelled downloads no longer come back after a restart
- Smoother download speed when a speed limit is set (the speed shown is averaged over 5 seconds)
- Browsers no longer offer to save API keys and server passwords as website logins
- Community Apps shows the correct release date and a cleaner description

## 📦 Installation
See the [README](https://github.com/jlightner86/jellylooter#installation) for Unraid, Docker, Docker Compose and Docker Desktop instructions.

```bash
docker pull ghcr.io/jlightner86/jellylooter:latest
```

## 🔗 Links
- **Pro license:** https://lightwave43.gumroad.com/l/rmtmrr
- **Issues:** https://github.com/jlightner86/jellylooter/issues
