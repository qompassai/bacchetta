# bacchetta-tui

Terminal front end for the bacchetta provisioning server: device
inventory, read-only diagnostics, and the pending-approvals
surface. Verdicts in the approvals queue come from the server's
own `gate::decide()`; the TUI composes and judges mutations but
never executes them.

## Fonts — what the TUI can and cannot control

A terminal application renders with the **terminal's** font. The
TUI cannot select, load, or switch the font its text is drawn
with; any TUI that claims otherwise is describing its terminal's
settings. What the estate controls is the terminal configuration:

The estate default typeface is **Daddy Time Mono Nerd Font**
(Owner commission 2026-11-28), installed system-wide on primo
(`/usr/share/fonts/TTF/DaddyTimeMonoNerdFont-Regular.ttf`).
Configure the terminal to use it:

Alacritty (`~/.config/alacritty/alacritty.toml`):

```toml
[font]
normal = { family = "DaddyTimeMono Nerd Font" }
size = 12
```

WezTerm (`~/.wezterm.lua`):

```lua
config.font = wezterm.font("DaddyTimeMono Nerd Font")
```

foot (`~/.config/foot/foot.ini`):

```ini
font=DaddyTimeMono Nerd Font:size=12
```

kitty (`~/.config/kitty/kitty.conf`):

```
font_family DaddyTimeMono Nerd Font
```

The GUI (`bacchetta-gui`) runs its own renderer, so it *can* and does
switch fonts itself: Daddy Time Mono Nerd Font by default, with a
persisted switcher in its Settings surface. Both front ends share
the same choice through `ui-settings.json` in the bacchetta home —
set the font in the GUI and the file records it; the TUI reads
the same file so tooling can report the estate's chosen family,
even though the terminal remains the TUI's font authority.

## Captures

`bacchetta-tui capture-text <path>` renders the fixture fleet (no
terminal, no real inventory) to a text file — the deterministic
capture used by the build gates.
