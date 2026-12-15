import crypto from 'node:crypto';

const MAX_CHUNK_BYTES = 64 * 1024;
const MAX_QUEUE_BYTES = 1024 * 1024;
const MAX_RECORDS = 4096;
const MAX_CHANNELS = 128;
const DEFAULT_TTL_MS = 10 * 60 * 1000;
const LEASE_MS = 15000;
const MAX_ATTEMPTS = 8;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function createResidentialProxyChannel({
  ttlMs = DEFAULT_TTL_MS,
  leaseMs = LEASE_MS,
  maxChannels = MAX_CHANNELS,
  maxQueueBytes = MAX_QUEUE_BYTES,
  maxChunkBytes = MAX_CHUNK_BYTES,
  maxRecords = MAX_RECORDS
} = {}) {
  for (const [value, min] of [
    [ttlMs, 1000],
    [leaseMs, 1000],
    [maxChannels, 1],
    [maxQueueBytes, 1024],
    [maxChunkBytes, 1],
    [maxRecords, 1]
  ]) {
    if (!Number.isSafeInteger(value) || value < min) {
      throw new Error('INVALID_RESIDENTIAL_CHANNEL_LIMIT');
    }
  }

  if (maxChunkBytes > 64 * 1024 ||
      maxQueueBytes < maxChunkBytes ||
      maxRecords > 100000) {
    throw new Error('RESIDENTIAL_CHANNEL_LIMIT_OUT_OF_RANGE');
  }

  const channels = new Map();

  function digest(value) {
    return crypto.createHash('sha256').update(value).digest('hex');
  }

  function authenticate(channel, role, identity, token) {
    const expectedId = role === 'customer'
      ? channel.customerId
      : role === 'device' ? channel.deviceId : null;

    const expectedToken = role === 'customer'
      ? channel.customerToken
      : role === 'device' ? channel.deviceToken : null;

    const suppliedId = role === 'customer'
      ? identity?.customerId
      : role === 'device' ? identity?.deviceId : null;

    if (!expectedId || suppliedId !== expectedId) {
      throw new Error('RESIDENTIAL_CHANNEL_IDENTITY_MISMATCH');
    }

    if (typeof token !== 'string' ||
        token.length !== expectedToken.length ||
        !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expectedToken))) {
      throw new Error('RESIDENTIAL_CHANNEL_AUTH_FAILED');
    }
  }

  function getChannel(sessionId) {
    const channel = channels.get(sessionId);
    if (!channel) throw new Error('RESIDENTIAL_CHANNEL_NOT_FOUND');

    if (Date.now() >= channel.expiresAt) {
      close(sessionId, 'EXPIRED');
      throw new Error('RESIDENTIAL_CHANNEL_EXPIRED');
    }

    return channel;
  }

  function create({ sessionId, customerId, deviceId, authorized }) {
    if (authorized !== true ||
        typeof sessionId !== 'string' || !UUID.test(sessionId) ||
        typeof customerId !== 'string' || !customerId ||
        typeof deviceId !== 'string' || !UUID.test(deviceId)) {
      throw new Error('RESIDENTIAL_CHANNEL_AUTHORIZATION_REQUIRED');
    }

    cleanupExpired();

    if (channels.has(sessionId)) {
      throw new Error('RESIDENTIAL_CHANNEL_ALREADY_EXISTS');
    }

    if (channels.size >= maxChannels) {
      throw new Error('RESIDENTIAL_CHANNEL_CAPACITY');
    }

    const now = Date.now();
    const customerToken = crypto.randomBytes(32).toString('hex');
    const deviceToken = crypto.randomBytes(32).toString('hex');

    channels.set(sessionId, {
      sessionId,
      customerId,
      deviceId,
      customerToken,
      deviceToken,
      createdAt: now,
      expiresAt: now + ttlMs,
      closed: false,
      closeReason: null,
      records: new Map(),
      queuedBytes: 0,
      bytesUp: 0,
      bytesDown: 0,
      ackedIds: []
    });

    return {
      sessionId,
      customerToken,
      deviceToken,
      expiresAt: now + ttlMs
    };
  }

  function enqueue(sessionId, direction, chunkId, data, identity, token) {
    const channel = getChannel(sessionId);

    const senderRole = direction === 'toDevice' ? 'customer'
      : direction === 'toBuyer' ? 'device' : null;

    if (!senderRole) throw new Error('INVALID_RESIDENTIAL_DIRECTION');

    authenticate(channel, senderRole, identity, token);

    if (typeof chunkId !== 'string' || !UUID.test(chunkId)) {
      throw new Error('INVALID_RESIDENTIAL_CHUNK_ID');
    }

    if (typeof data !== 'string' ||
        data.length === 0 ||
        data.length > Math.ceil(maxChunkBytes / 3) * 4 + 4 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data)) {
      throw new Error('INVALID_RESIDENTIAL_CHUNK');
    }

    const buffer = Buffer.from(data, 'base64');

    if (!buffer.length ||
        buffer.length > maxChunkBytes ||
        buffer.toString('base64') !== data) {
      throw new Error('RESIDENTIAL_CHUNK_SIZE_LIMIT');
    }

    const contentHash = digest(buffer);
    const existing = channel.records.get(chunkId);

    if (existing) {
      if (existing.direction !== direction ||
          existing.contentHash !== contentHash) {
        throw new Error('RESIDENTIAL_CHUNK_ID_CONFLICT');
      }

      return {
        accepted: true,
        duplicate: true,
        acknowledged: existing.status === 'acked',
        bytes: existing.bytes
      };
    }

    if (channel.records.size >= maxRecords) {
      throw new Error('RESIDENTIAL_RECORD_CAPACITY');
    }

    if (channel.queuedBytes + buffer.length > maxQueueBytes) {
      throw new Error('RESIDENTIAL_BACKPRESSURE');
    }

    channel.records.set(chunkId, {
      id: chunkId,
      direction,
      data,
      bytes: buffer.length,
      contentHash,
      status: 'queued',
      leaseId: null,
      leaseUntil: 0,
      attempts: 0,
      createdAt: Date.now(),
      acknowledgedAt: null
    });

    channel.queuedBytes += buffer.length;

    return {
      accepted: true,
      duplicate: false,
      bytes: buffer.length
    };
  }

  function claim(sessionId, recipientRole, identity, token, maxItems = 8) {
    const channel = getChannel(sessionId);

    if (!['customer', 'device'].includes(recipientRole)) {
      throw new Error('INVALID_RESIDENTIAL_RECIPIENT');
    }

    authenticate(channel, recipientRole, identity, token);

    const expectedDirection = recipientRole === 'device'
      ? 'toDevice' : 'toBuyer';

    const count = Math.max(1, Math.min(8, Number(maxItems) || 1));
    const now = Date.now();
    const items = [];

    for (const record of channel.records.values()) {
      if (items.length >= count) break;
      if (record.direction !== expectedDirection || record.status === 'acked') {
        continue;
      }

      if (record.status === 'inflight' && now < record.leaseUntil) {
        continue;
      }

      if (record.attempts >= MAX_ATTEMPTS) {
        close(sessionId, 'DELIVERY_RETRY_LIMIT');
        throw new Error('RESIDENTIAL_DELIVERY_RETRY_LIMIT');
      }

      record.status = 'inflight';
      record.attempts += 1;
      record.leaseId = crypto.randomUUID();
      record.leaseUntil = now + leaseMs;

      items.push({
        id: record.id,
        data: record.data,
        bytes: record.bytes,
        leaseId: record.leaseId,
        leaseUntil: record.leaseUntil,
        attempt: record.attempts
      });
    }

    return { sessionId, items };
  }

  function acknowledge(sessionId, recipientRole, chunkId, leaseId, identity, token) {
    const channel = getChannel(sessionId);

    authenticate(channel, recipientRole, identity, token);

    const expectedDirection = recipientRole === 'device'
      ? 'toDevice' : recipientRole === 'customer' ? 'toBuyer' : null;

    if (!expectedDirection) {
      throw new Error('INVALID_RESIDENTIAL_RECIPIENT');
    }

    const record = channel.records.get(chunkId);
    if (!record || record.direction !== expectedDirection) {
      throw new Error('RESIDENTIAL_CHUNK_NOT_FOUND');
    }

    if (record.status === 'acked') {
      return { acknowledged: true, duplicate: true };
    }

    if (record.status !== 'inflight' ||
        record.leaseId !== leaseId ||
        Date.now() >= record.leaseUntil) {
      throw new Error('RESIDENTIAL_ACK_LEASE_INVALID');
    }

    record.status = 'acked';
    record.acknowledgedAt = Date.now();
    record.leaseId = null;
    record.leaseUntil = 0;

    channel.queuedBytes = Math.max(0, channel.queuedBytes - record.bytes);

    if (record.direction === 'toDevice') {
      channel.bytesUp += record.bytes;
    } else {
      channel.bytesDown += record.bytes;
    }

    channel.ackedIds.push(record.id);

    // Retain accounting metadata, but release acknowledged payload bytes.
    record.data = '';

    return {
      acknowledged: true,
      duplicate: false,
      bytes: record.bytes,
      bytesUp: channel.bytesUp,
      bytesDown: channel.bytesDown
    };
  }

  function report(sessionId) {
    const channel = getChannel(sessionId);
    const ids = [...channel.ackedIds].sort();

    const canonical = JSON.stringify({
      sessionId,
      bytesUp: channel.bytesUp,
      bytesDown: channel.bytesDown,
      acknowledgedChunkIds: ids
    });

    return {
      sessionId,
      bytesUp: channel.bytesUp,
      bytesDown: channel.bytesDown,
      acknowledgedChunks: ids.length,
      pendingBytes: channel.queuedBytes,
      reportHash: digest(canonical)
    };
  }

  function close(sessionId, reason = 'CLOSED') {
    const channel = channels.get(sessionId);
    if (!channel) return false;

    channel.closed = true;
    channel.closeReason = String(reason).slice(0, 80);
    channel.customerToken = '';
    channel.deviceToken = '';
    channel.records.clear();
    channel.queuedBytes = 0;
    channels.delete(sessionId);
    return true;
  }

  function cleanupExpired() {
    const now = Date.now();
    let count = 0;

    for (const [sessionId, channel] of channels) {
      if (now >= channel.expiresAt) {
        close(sessionId, 'EXPIRED');
        count++;
      }
    }

    return count;
  }

  function stats() {
    cleanupExpired();

    let queuedBytes = 0;
    let pendingChunks = 0;

    for (const channel of channels.values()) {
      queuedBytes += channel.queuedBytes;
      for (const record of channel.records.values()) {
        if (record.status !== 'acked') pendingChunks++;
      }
    }

    return {
      activeChannels: channels.size,
      queuedBytes,
      pendingChunks,
      maxChunkBytes,
      maxQueueBytes,
      maxRecords
    };
  }

  return {
    create,
    enqueue,
    claim,
    acknowledge,
    report,
    close,
    cleanupExpired,
    stats
  };
}
