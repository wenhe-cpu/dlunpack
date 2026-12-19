#!/bin/sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
app="$project_dir/dlunpack.app"
resources="$app/Contents/Resources/app"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$resources/bin" "$resources/dlunpack" "$resources/vendor"

# Copy the runtime code, but not tests or local caches.
for file in "$project_dir"/dlunpack/*.py; do
    cp "$file" "$resources/dlunpack/"
done
cp "$project_dir/bin/dlunpack-gui" "$resources/bin/dlunpack-gui"
cp -R "$project_dir/vendor/7zip" "$resources/vendor/"
cp -R "$project_dir/vendor/rarlab" "$resources/vendor/"
cp -R "$project_dir/vendor/lz4" "$resources/vendor/"
if [ -f "$project_dir/assets/AppIcon.icns" ]; then
    cp "$project_dir/assets/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
fi
mkdir -p "$resources/assets"
for asset in AppIcon.icns AppIcon.png; do
    if [ -f "$project_dir/assets/$asset" ]; then
        cp "$project_dir/assets/$asset" "$resources/assets/$asset"
    fi
done

cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>dlunpack</string>
  <key>CFBundleIdentifier</key>
  <string>local.dlunpack.app</string>
  <key>CFBundleName</key>
  <string>dlunpack</string>
  <key>CFBundleDisplayName</key>
  <string>dlunpack</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleSignature</key>
  <string>????</string>
  <key>CFBundleVersion</key>
  <string>0.16.0</string>
  <key>CFBundleShortVersionString</key>
  <string>0.16.0</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSDocumentsFolderUsageDescription</key>
  <string>dlunpack 需要读取你选择的压缩包和输出解压结果。</string>
  <key>NSDownloadsFolderUsageDescription</key>
  <string>dlunpack 需要读取你选择下载的压缩包和保存解压结果。</string>
  <key>NSDesktopFolderUsageDescription</key>
  <string>dlunpack 需要读取你放在桌面的压缩包。</string>
</dict>
</plist>
PLIST

cat > "$app/Contents/MacOS/dlunpack" <<'SH'
#!/bin/sh
set -eu
contents_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
log_dir="$HOME/Library/Logs"
mkdir -p "$log_dir"
exec "$contents_dir/Resources/app/bin/dlunpack-gui" "$@" >>"$log_dir/dlunpack-gui.log" 2>&1
SH

chmod +x "$app/Contents/MacOS/dlunpack" "$resources/bin/dlunpack-gui"
codesign --force --deep --sign - "$app" >/dev/null 2>&1 || true
printf '%s\n' "$app"
