import os from 'node:os';
import { readFile } from 'node:fs/promises';

async function readLinuxRelease() {
  try {
    const content = await readFile('/etc/os-release', 'utf8');
    const values = {};

    for (const line of content.split('\n')) {
      const match = line.match(/^([A-Z_]+)=(.*)$/);
      if (!match) continue;

      values[match[1]] = match[2].replace(/^["']|["']$/g, '');
    }

    return {
      id: values.ID || 'unknown',
      name: values.PRETTY_NAME || values.NAME || 'Unknown Linux',
      version: values.VERSION_ID || 'unknown'
    };
  } catch {
    return {
      id: 'unknown',
      name: 'Unknown Linux',
      version: 'unknown'
    };
  }
}

export async function detectPlatform() {
  const release = await readLinuxRelease();

  return {
    kernel: os.type(),
    kernelRelease: os.release(),
    architecture: os.arch(),
    hostname: os.hostname(),
    nodeVersion: process.version,
    distribution: release,
    androidEnvironment:
      Boolean(process.env.ANDROID_ROOT) ||
      Boolean(process.env.ANDROID_DATA),
    prootEnvironment:
      Boolean(process.env.PROOT_TMP_DIR) ||
      Boolean(process.env.PROOT_LOADER)
  };
}
