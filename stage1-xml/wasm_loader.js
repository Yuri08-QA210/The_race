/**
 * wasm_loader.js - Babel Protocol Wasm Validator Loader
 * Loads xml_validator.wasm and provides tag validation interface.
 *
 * Usage as module:
 *   const WasmValidator = require('./wasm_loader');
 *   const v = new WasmValidator();
 *   await v.init();
 *   const tags = v.getValidTags();
 *
 * Usage standalone:
 *   node wasm_loader.js
 *   Outputs: ["babeldata","babelquery","babelrequest"]
 */

const fs = require('fs');
const path = require('path');

class WasmValidator {
    constructor() {
        this.wasm = null;
        this.memory = null;
    }

    /**
     * Initialize the Wasm module by loading and instantiating xml_validator.wasm
     * Provides the env.getTimestamp import required by the module.
     */
    async init() {
        const wasmPath = path.join(__dirname, 'xml_validator.wasm');

        if (!fs.existsSync(wasmPath)) {
            throw new Error(`Wasm module not found at ${wasmPath}`);
        }

        const wasmBuffer = fs.readFileSync(wasmPath);

        // Import object matching the WAT imports
        const importObject = {
            env: {
                getTimestamp: () => {
                    // Provide current timestamp for anti-debug checks
                    return Math.floor(Date.now() / 1000) & 0x7FFFFFFF;
                }
            }
        };

        const { instance } = await WebAssembly.instantiate(wasmBuffer, importObject);

        this.wasm = instance.exports;
        this.memory = this.wasm.memory;
    }

    /**
     * Get the list of valid XML tag names by querying the Wasm module.
     * Calls getTagCount, then getValidTag/getValidTagLen for each.
     * @returns {string[]} Array of valid tag name strings
     */
    getValidTags() {
        if (!this.wasm) {
            throw new Error('Wasm module not initialized. Call init() first.');
        }

        const count = this.wasm.getTagCount();
        const tags = [];

        for (let i = 0; i < count; i++) {
            const ptr = this.wasm.getValidTag(i);
            const len = this.wasm.getValidTagLen(i);

            if (ptr === 0 || len === 0) continue;

            // Read the decrypted tag string from Wasm memory
            const bytes = new Uint8Array(this.memory.buffer, ptr, len);
            const tag = Buffer.from(bytes).toString('utf-8');
            tags.push(tag);
        }

        return tags;
    }

    /**
     * Validate a tag name against the Wasm module's tag list.
     * @param {string} tag - The tag name to validate
     * @returns {boolean} True if the tag is valid
     */
    validateTag(tag) {
        if (!this.wasm) {
            throw new Error('Wasm module not initialized. Call init() first.');
        }

        // Write the tag string into Wasm memory at a safe offset (offset 500)
        const inputOffset = 500;
        const tagBuffer = Buffer.from(tag, 'utf-8');
        const memView = new Uint8Array(this.memory.buffer);

        for (let i = 0; i < tagBuffer.length; i++) {
            memView[inputOffset + i] = tagBuffer[i];
        }

        return this.wasm.validateTag(inputOffset, tagBuffer.length) === 1;
    }

    /**
     * Get the schema version from the Wasm module.
     * @returns {number} Schema version as integer
     */
    getSchemaVersion() {
        if (!this.wasm) return 0;
        return this.wasm.getSchemaVersion();
    }

    /**
     * Get the (fake) encryption key from the Wasm module.
     * Note: This returns a decoy key, not the real XOR key.
     * @returns {number} Decoy encryption key
     */
    getEncryptionKey() {
        if (!this.wasm) return 0;
        return this.wasm.getEncryptionKey();
    }
}

// Standalone execution: output valid tags as JSON
if (require.main === module) {
    const validator = new WasmValidator();
    validator.init()
        .then(() => {
            const tags = validator.getValidTags();
            console.log(JSON.stringify(tags));
        })
        .catch((err) => {
            console.error('Failed to load Wasm validator:', err.message);
            process.exit(1);
        });
}

module.exports = WasmValidator;
