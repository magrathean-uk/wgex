-- SPDX-License-Identifier: MIT
-- Drive the app's save panel (just lab diag): the diagnostics export panel and the Save Log panel are both an NSSavePanel,
-- a window or sheet of the app with a Save and a Cancel button and the name field as its first text field. Arguments are
-- data, never AppleScript source: process name, mode, then for save a full destination path (the name field takes a path).
--   state            panel=open or panel=none
--   save PATH        type the path, press Save; panel=saved, or panel=still-open when the panel refused to close
--   cancel           press Cancel; panel=cancelled
-- Anything else: panel=error. Run through asu.sh; needs the Accessibility TCC row seeded by seed-tcc.sh.
on run argv
  if (count of argv) < 2 then return "panel=error"
  set appName to item 1 of argv
  set modeName to item 2 of argv
  set destination to ""
  if modeName is "save" then
    if (count of argv) is not 3 then return "panel=error"
    set destination to item 3 of argv
  else if modeName is not in {"state", "cancel"} then
    return "panel=error"
  end if
  try
    tell application "System Events"
      if not (exists process appName) then return "panel=none"
      tell process appName
        set holderKind to ""
        set winIndex to 0
        repeat with i from 1 to (count of windows)
          try
            if exists button "Save" of window i then
              set holderKind to "window"
              set winIndex to i
              exit repeat
            end if
          end try
          try
            if exists button "Save" of sheet 1 of window i then
              set holderKind to "sheet"
              set winIndex to i
              exit repeat
            end if
          end try
        end repeat
        if holderKind is "" then return "panel=none"
        if modeName is "state" then return "panel=open"
        if modeName is "cancel" then
          if holderKind is "window" then click button "Cancel" of window winIndex
          if holderKind is "sheet" then click button "Cancel" of sheet 1 of window winIndex
          return "panel=cancelled"
        end if
        if holderKind is "window" then
          set value of text field 1 of window winIndex to destination
          delay 0.3
          click button "Save" of window winIndex
        else
          set value of text field 1 of sheet 1 of window winIndex to destination
          delay 0.3
          click button "Save" of sheet 1 of window winIndex
        end if
        delay 1.5
        repeat with i from 1 to (count of windows)
          try
            if exists button "Save" of window i then return "panel=still-open"
          end try
          try
            if exists button "Save" of sheet 1 of window i then return "panel=still-open"
          end try
        end repeat
        return "panel=saved"
      end tell
    end tell
  on error
    return "panel=error"
  end try
end run
