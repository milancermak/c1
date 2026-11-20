# C1 app icon

[c1.svg](c1.svg) is the source. The split field, rounded silhouette, numeral 1,
cap line, baseline and ivory/charcoal colors define the approved C1 icon.

[c1.png](c1.png) is the transparent 1024×1024 export.
[c1.icns](c1.icns) includes the standard macOS icon sizes; use it in C1's app
bundle so the app is recognizable in the Dock and Command+Tab.

Colors: ivory #F4F1E9, charcoal #303438.

Re-export the PNG with librsvg:

~~~sh
rsvg-convert -w 1024 -h 1024 assets/c1.svg -o assets/c1.png
~~~

Use sips to resize into a temporary .iconset directory and iconutil to produce
the .icns file. Preserve the alpha channel and the source's 1024×1024 canvas.
