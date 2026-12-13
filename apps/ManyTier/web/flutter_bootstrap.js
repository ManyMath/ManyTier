{{flutter_js}}
{{flutter_build_config}}

// Keep every request on this origin. CanvasKit loads from the build's own
// canvaskit/ directory, and when a glyph is missing from the bundled fonts
// the engine looks for fallback fonts under assets/fonts/fallback/ instead
// of fonts.gstatic.com.
_flutter.loader.load({
  config: {
    canvasKitBaseUrl: "canvaskit/",
    fontFallbackBaseUrl: "assets/fonts/fallback/",
  },
});
