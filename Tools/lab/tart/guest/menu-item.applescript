-- SPDX-License-Identifier: MIT
-- Choose one menu item of an app by menu and item title (just lab diag: Help > Export Diagnostics...). Arguments are data,
-- never AppleScript source: process name, menu title, item title. One fixed result line: menu=clicked, menu=missing or
-- menu=error. Run through asu.sh; the calling binary needs the Accessibility TCC row seeded by seed-tcc.sh.
on run argv
  if (count of argv) is not 3 then return "menu=error"
  set appName to item 1 of argv
  set menuName to item 2 of argv
  set itemName to item 3 of argv
  try
    tell application "System Events"
      if not (exists process appName) then return "menu=missing"
      tell process appName
        set frontmost to true
        if not (exists menu item itemName of menu menuName of menu bar 1) then return "menu=missing"
        click menu item itemName of menu menuName of menu bar 1
      end tell
    end tell
  on error
    return "menu=error"
  end try
  return "menu=clicked"
end run
