/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['./src/main/resources/templates/**/*.html'],
  theme: {
    extend: {
      colors: {
        ink: '#111111',
        paper: '#f5f1e8',
        orange: '#ff5e00',
        blue: '#2563eb',
        green: '#16a34a',
        red: '#dc2626',
        yellow: '#facc15',
      },
      boxShadow: {
        hard: '6px 6px 0 #111111',
        'hard-sm': '4px 4px 0 #111111',
        'hard-lg': '8px 8px 0 #111111',
        'hard-red': '6px 6px 0 #dc2626',
      },
      // border-3 is used by the toast/button markup but is not a Tailwind default
      borderWidth: {
        3: '3px',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
