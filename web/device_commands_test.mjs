/**
 * Befehle im Dialog nach „+ Gerät“: genau vier Zeilen, ohne Kommentar.
 * Run: node web/device_commands_test.mjs
 */
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
const fn = src.match(/function buildDeviceCommands\(\) \{[\s\S]*?\n\}/);
if (!fn) throw new Error('buildDeviceCommands nicht gefunden');

const got = new Function(`${fn[0]}\nreturn buildDeviceCommands();`)();
const want = [
  'mkdir -p ~/.config/ssh-sync',
  'nano ~/.config/ssh-sync/config.json',
  'ssh-sync unlock',
  'systemctl --user enable --now ssh-sync',
].join('\n');
if (got !== want) throw new Error(`Befehle weichen ab:\n${got}`);

console.log('device_commands_test ok');
