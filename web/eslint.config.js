import js from "@eslint/js";
import tseslint from "typescript-eslint";
import react from "eslint-plugin-react";
import reactHooks from "eslint-plugin-react-hooks";

export default tseslint.config(
  { ignores: ["dist", "e2e-results", "src/api/schema.d.ts"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    plugins: {
      react,
      "react-hooks": reactHooks,
    },
    settings: {
      react: { version: "detect" },
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      // Security gate (TASKS 2.8): forbid dangerouslySetInnerHTML across the entire frontend.
      "react/no-danger": "error",
      // Security gate (TASKS 2.8): never store auth tokens or secrets in browser Web Storage.
      "no-restricted-globals": [
        "error",
        {
          name: "localStorage",
          message: "Nunca guardes tokens ou estado de sessão em localStorage (usa cookies HttpOnly).",
        },
        {
          name: "sessionStorage",
          message: "Nunca guardes tokens ou estado de sessão em sessionStorage (usa cookies HttpOnly).",
        },
      ],
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML é proibido no Vigia (TASKS 2.8).",
        },
      ],
    },
  },
);
