// Shared color channels keep opacity utilities consistent across both themes.
const rgb = name => 'rgb(var(--' + name + '-rgb) / <alpha-value>)';
const accent = { 200: rgb('accent'), 300: rgb('accent'), 400: rgb('accent'), 500: '#255adb', 600: '#1949bc' };

/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ["./templates/**/*.html", "./static/js/**/*.js"],
  safelist: ["border-amber-300/20", "text-amber-200", "border-emerald-300/20", "text-emerald-200"],
  darkMode: ["selector", '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        void: "#0a1426",
        white: rgb("ink"),
        slate: {
          100: rgb("ink"), 200: rgb("ink"), 300: rgb("body"),
          400: rgb("muted"), 500: rgb("muted"), 600: rgb("muted"), 950: rgb("inset")
        },
        orbit: accent,
        plasma: accent,
        nebula: { 200: rgb('teal'), 300: rgb('teal'), 400: rgb('teal'), 500: rgb('teal'), 600: '#0f7169' },
        emerald: { 100: rgb('success'), 200: rgb('success'), 300: rgb('success'), 950: rgb('inset') },
        rose: { 100: rgb('danger'), 200: rgb('danger'), 300: rgb('danger'), 400: rgb('danger'), 950: rgb('inset') },
        amber: { 100: rgb('warning'), 200: rgb('warning'), 300: rgb('warning') },
      },
      fontFamily: {
        sans: ['"Inter"', '"Segoe UI"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"SFMono-Regular"', 'Consolas', '"Liberation Mono"', 'monospace']
      },
      fontWeight: { hairline: '600', extralight: '600', light: '400' },
      borderRadius: { lg: '5px', xl: '6px', '2xl': '8px' },
      letterSpacing: { wider: '.045em', widest: '.06em' },
      fontSize: {
        sm: ['.8125rem', '1.25rem'],
        lg: ['1rem', '1.45rem'],
        xl: ['1.0625rem', '1.5rem'],
        '3xl': ['1.4375rem', '1.875rem'],
        '4xl': ['1.5rem', '2rem']
      },
    }
  },
  plugins: []
};
