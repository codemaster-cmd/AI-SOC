/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#0a0f1d',
          dark: '#0a0f1d',
          surface: '#111827',
          panel: '#0f172a',
          card: '#182235',
          border: '#22324d',
          primary: '#0ea5e9',
          accent: '#38bdf8',
          'accent-hover': '#0ea5e9',
          danger: '#ef4444',
          warning: '#f59e0b',
          success: '#10b981',
          info: '#3b82f6',
          muted: '#64748b'
        }
      }
    },
  },
  plugins: [],
}
