# アプリアイコン

imagegen スキルの内蔵ツールで制作しました。初稿を生成し、透明な余白を保ったまま台座の透過ムラを整えた版を採用しました。採用した原本は yyassets の `ui/yy-network/exec-ce241c19-70dd-4d09-9b14-fd18e05e081b.png` にあります。

- `yy-network.png` は 128 × 128 px のウィンドウ用アイコンです。
- `yy-network.ico` は 16〜256 px の10サイズを含む Windows 実行ファイル用アイコンです。リソース定義は `yy-network.rc` にあります。

## 初稿のプロンプト

Use case: logo-brand. Asset type: Windows desktop application icon for yy-network, a network topology editor and packet simulator. Create one centered, compact rounded-square badge with a deep navy base. Inside, draw a bold icy-cyan network symbol with three large circular nodes joined by two thick diagonal strokes, forming a clear Y-shaped branching topology. Put a single warm amber packet dot on the top-right link, integrated into the silhouette. Minimal flat, crisp vector-like raster design with very high contrast, simple geometry and generous breathing room inside the tile. The rounded square occupies about 88–92% of a square canvas and has genuine alpha transparency outside its rounded silhouette. Crisp edges suitable for Lanczos downscaling and a recognizable silhouette at 16 px. No text, lettering, border, scenery, texture, shadow, gradients, mockup, additional icon variants, or watermark.

## 採用版の編集プロンプト

Use case: logo-brand. Edit this exact yy-network app icon to clean up its alpha channel for Windows. Preserve the original centered rounded-square silhouette, the deep navy color, the cyan three-node branching topology and the single amber packet dot. Make the entire interior of the navy badge flat, uniform and fully opaque all the way to its antialiased perimeter. Keep genuine transparent alpha only outside the rounded-square silhouette. Remove the mottled transparency and patches visible within the tile when composited on a light background. Preserve the high contrast, the positions and thicknesses of the symbol and the large central negative space. Crisp minimal raster icon, square canvas, no text, shadow, border, or extra artwork.
