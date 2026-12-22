#!/bin/bash

# Directory of the add-on sources
ADDON_DIR="."

# Name of the output file (e.g. my-addon.xpi)
OUTPUT_FILE="spam.shield.xpi"

# Remove the output file if it already exists
if [ -f "$OUTPUT_FILE" ]; then
    rm "$OUTPUT_FILE"
    echo "Removed old $OUTPUT_FILE."
fi

# Compress the add-on code into a ZIP (XPI) archive
zip -r "$OUTPUT_FILE" "$ADDON_DIR" -x "*.zip" "*.xpi" "*.sh" ".git/*" ".github/*" ".gitignore" "node_modules/*" "package.json" "package-lock.json" "*.md" "*.svg" "LICENSE" "screenshots/*" "docs/*" "ideas/*" "tests/*" "WEBEXT-LINTER-CACHE/*" "xpi-review-*/*"

echo "Add-on successfully packed into $OUTPUT_FILE."
