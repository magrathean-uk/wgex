-- SPDX-License-Identifier: MIT
-- Issue 13: presses one command of WGEX's menu bar (menu bar 1: the app's own menus) found by its accessibility identifier
-- (argument 1) or, failing that, by its exact title (argument 2). Run in the guest console session only (gui run).
-- Prints menu-item=clicked or menu-item=missing; never reads or prints anything else.
on run argv
	set wantedID to item 1 of argv
	set wantedName to item 2 of argv
	tell application "System Events" to tell process "WGEX"
		repeat with barItem in menu bar items of menu bar 1
			try
				repeat with candidate in menu items of menu 1 of barItem
					set ident to ""
					try
						set ident to value of attribute "AXIdentifier" of candidate
					end try
					set title to ""
					try
						set title to name of candidate
					end try
					if ident is wantedID or title is wantedName then
						click candidate
						return "menu-item=clicked"
					end if
				end repeat
			end try
		end repeat
	end tell
	return "menu-item=missing"
end run
