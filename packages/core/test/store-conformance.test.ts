import { MemoryStore } from "../src/store/memory.js";
import { runStoreConformance } from "../src/conformance/store.js";

runStoreConformance({
  label: "MemoryStore",
  createStore: () => new MemoryStore(),
});
