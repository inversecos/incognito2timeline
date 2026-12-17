# incognito_timeline

Recovers traces of Chrome incognito browsing from memory after the incognito window is closed, and after Chrome has fully exited. It reads Chrome, Windows Explorer and Discord, and prints a timeline:

```
Timestamp (UTC) | URL | Page title | Source | Mode | Copies
```

Full results are saved to `chromehist.csv` next to the script.

## Usage

Run from PowerShell as administrator.

Incognito window closed, Chrome still running:

```powershell
python incognito_timeline.py --mode live
```

Chrome fully exited:

```powershell
python incognito_timeline.py --mode post-exit
```

