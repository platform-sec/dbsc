import js from "@eslint/js";
import tseslint from "typescript-eslint";
import dbsc from "@platform-sec/dbsc-lint-rules";

export default tseslint.config(
  {
    ignores: ["dist/**", "coverage/**", "node_modules/**"],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.ts", "test/**/*.ts", "*.ts"],
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
        },
      ],
    },
  },
  {
    files: ["src/**/*.ts"],
    plugins: {
      dbsc,
    },
    rules: {
      "dbsc/no-unrestricted-jwt-verify": "error",
    },
  },
);
