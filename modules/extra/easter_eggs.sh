#!/usr/bin/env bash
# Neškodný kalendář svátků a projektových Easter Eggů.
# Při načtení pouze registruje položku menu; nic nevypisuje ani nemění.
set -u
show_calendar_easter_eggs() {
    local message
    if ! command -v python3 >/dev/null 2>&1; then
        whiptail --title "$TITLE - Easter Eggy" --msgbox "Pro kalendář Easter Eggů je potřeba Python 3." 10 76
        return
    fi
    message=$(python3 "$SCRIPT_DIR/lib/easter_eggs.py" 2>&1) || {
        whiptail --title "$TITLE - Easter Eggy" --scrolltext --msgbox "Kalendář se nepodařilo načíst:\n\n$message" 12 76
        return
    }
    whiptail --title "$TITLE - Svátky a Easter Eggy" --scrolltext --msgbox "$message" 20 78
}
MENU_ENTRIES+=("easter_eggs|Svátky a Easter Eggy|show_calendar_easter_eggs")
