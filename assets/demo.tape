# Render with Charmbracelet VHS: vhs assets/demo.tape
# Produces a crisp ~15s social clip (MP4) for X, Reddit, and LinkedIn.

Output assets/demo.mp4
# Output assets/demo.gif

Require uvx

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set Width 1200
Set Height 640
Set Padding 24
Set WindowBar Colorful
Set BorderRadius 8
Set TypingSpeed 35ms
Set Theme "GitHub Dark"

# Clean, neutral prompt with zero local paths
Hide
Type 'export PS1="\[\e[32m\]~/app \$\[\e[0m\] "'
Enter
Type "clear"
Enter
Show

Sleep 400ms

# 1. Zero-install CI & test suite scorecard against a public GitHub repo
Type "uvx greenlight-ci withastro/astro"
Enter
Sleep 4s

# 2. Real GitHub Actions critical-path telemetry (p50/p95, setup vs test, flakes)
Type "uvx --from greenlight-ci greenlight-history --repo pydantic/pydantic --workflow ci.yml --limit 10"
Enter
Sleep 4.5s

# 3. Rule #2 anti-cheat assertion & test-integrity verification
Type "uvx --from greenlight-ci greenlight-verify verify . --base HEAD"
Enter
Sleep 3.5s
