import os from 'node:os';

const GATEWAY_URL = (
  process.env.ROARNET_GATEWAY_URL ||
  'http://127.0.0.1:3182'
).replace(/\/+$/, '');

function detectAndroidEnvironment() {
  const isAndroid = process.platform === 'android';

  const isTermux =
    Boolean(process.env.PREFIX?.includes('com.termux')) ||
    Boolean(process.env.TERMUX_VERSION);

  return {
    platform: process.platform,
    android: isAndroid,
    termux: isTermux,
    architecture: os.arch(),
    kernel: os.type(),
    kernelRelease: os.release(),
    hostname: os.hostname(),
    nodeVersion: process.version,
    androidRoot: Boolean(process.env.ANDROID_ROOT),
    androidData: Boolean(process.env.ANDROID_DATA)
  };
}

async function checkGateway() {
  try {
    const response = await fetch(
      `${GATEWAY_URL}/health`,
      { signal: AbortSignal.timeout(5000) }
    );

    const data = await response.json();

    console.log('\nRoarNet Gateway:');
    console.log('HTTP:', response.status);
    console.log('Status:', data.status ?? 'unknown');
    console.log('Mode:', data.mode ?? 'unknown');
    console.log(
      'Traffic forwarding:',
      data.trafficForwarding ?? 'unknown'
    );

    return response.ok;
  } catch (error) {
    console.log('\nGateway unavailable:', error.message);
    return false;
  }
}

async function main() {
  const device = detectAndroidEnvironment();

  if (!device.android) {
    console.error('This client requires Android.');
    process.exitCode = 1;
    return;
  }

  console.log('=== RoarNet Android Client ===');
  console.log('Platform:', device.platform);
  console.log('Android:', device.android);
  console.log('Termux:', device.termux);
  console.log('Architecture:', device.architecture);
  console.log('Kernel:', device.kernel);
  console.log('Kernel release:', device.kernelRelease);
  console.log('Hostname:', device.hostname);
  console.log('Node.js:', device.nodeVersion);

  const connected = await checkGateway();

  console.log('\nClient status:',
    connected ? 'Gateway reachable' : 'Waiting for Gateway'
  );

  console.log('Relay mode: disabled.');
  console.log('Provider SDK: inactive.');
  console.log('Traffic sharing: not enabled.');
}

main().catch(error => {
  console.error('RoarNet Android client error:', error);
  process.exitCode = 1;
});
