# Send to VirusTotal (unofficial)

Small Firefox extension: select an IOC (hash, IP, domain, URL), right-click, and it opens the matching VirusTotal page. Defanged IOCs (`hxxp://evil[.]com`, `1.2.3[.]4`) are cleaned automatically.

> Made with AI. This is a personal tool I built to reuse later, not a showcase of my programming skills.
> Not affiliated with VirusTotal.

## Use

- Right-click a selection or link, then **Analyser sur VirusTotal**
- Or select text and press `Alt+Shift+V`

## Install

1. Clone this repo
2. Open `about:debugging#/runtime/this-firefox` in Firefox
3. **Load Temporary Add-on...** and pick `manifest.json`

## Privacy

No API key, nothing stored. It only opens VirusTotal pages, so VirusTotal receives whatever you search. Don't use it on sensitive internal indicators.
