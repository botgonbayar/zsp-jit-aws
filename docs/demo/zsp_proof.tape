# Charm VHS 2.0.1 tape script — generates animated terminal proof (GIF + WebM)
# Run from repo root: vhs docs/demo/zsp_proof.tape

Output docs/demo/zsp_proof.gif
Output docs/demo/zsp_proof.webm

Set Shell "zsh"
Set FontFamily "Menlo"
Set FontSize 15
Set Width 1100
Set Height 640
Set Padding 22
Set WindowBar Colorful
Set BorderRadius 6
Set Theme "TokyoNight"
Set TypingSpeed 40ms

Hide
Type "clear"
Enter
Show

Type "bash docs/demo/replay_proof.sh"
Enter
Sleep 6.5s
