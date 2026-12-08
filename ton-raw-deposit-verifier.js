'use strict';

const crypto = require('node:crypto');
const { Cell } = require('@ton/core');

function tonHashToHex(value) {
  const raw = String(value || '').trim();
  if (/^[a-f0-9]{64}$/i.test(raw)) return raw.toLowerCase();
  if (!/^[A-Za-z0-9+/_-]{43,44}={0,2}$/.test(raw)) return null;
  try {
    const bytes = Buffer.from(raw.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    return bytes.length === 32 ? bytes.toString('hex') : null;
  } catch {
    return null;
  }
}

function decodeTonTextComment(message) {
  const body = message?.msg_data?.body
    || message?.message_content?.body
    || message?.body;
  if (typeof body !== 'string' || !body.trim() || body.length > 20000) return null;
  try {
    const bytes = Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    if (!bytes.length) return null;
    const cells = Cell.fromBoc(bytes);
    if (cells.length !== 1) return null;
    const slice = cells[0].beginParse();
    if (slice.remainingBits < 32 || slice.loadUint(32) !== 0) return null;
    const comment = slice.loadStringTail();
    return typeof comment === 'string' ? comment : null;
  } catch {
    return null;
  }
}

function decodeJettonTransferNotification(message) {
  const body = message?.msg_data?.body
    || message?.message_content?.body
    || message?.body;
  if (typeof body !== 'string' || !body.trim() || body.length > 20000) return null;
  try {
    const cells = Cell.fromBoc(Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
    if (cells.length !== 1) return null;
    const slice = cells[0].beginParse();
    if (slice.remainingBits < 32 || slice.loadUint(32) !== 0x7362d09c) return null;
    const queryId = slice.loadUintBig(64);
    const amount = slice.loadCoins();
    const sender = slice.loadAddress();
    const payloadIsRef = slice.loadBit();
    const payload = payloadIsRef ? slice.loadRef().beginParse() : slice;
    if (payload.remainingBits < 32 || payload.loadUint(32) !== 0) return null;
    const memo = payload.loadStringTail();
    if (!sender || typeof memo !== 'string') return null;
    return { queryId: queryId.toString(), amount: amount.toString(), sender: sender.toRawString(), memo };
  } catch {
    return null;
  }
}

function decodeTonStackAddress(record) {
  if (!record || !['slice', 'cell'].includes(record.type)) return null;
  const encoded = record.slice || record.cell;
  if (typeof encoded !== 'string' || !encoded.trim() || encoded.length > 20000) return null;
  const candidates = [
    Buffer.from(encoded.replace(/-/g, '+').replace(/_/g, '/'), 'base64'),
    /^[a-f0-9]+$/i.test(encoded) && encoded.length % 2 === 0 ? Buffer.from(encoded, 'hex') : null
  ].filter(Boolean);
  for (const bytes of candidates) {
    try {
      const cells = Cell.fromBoc(bytes);
      if (cells.length !== 1) continue;
      const address = cells[0].beginParse().loadAddress();
      if (address) return address.toRawString();
    } catch {}
  }
  return null;
}

function traceHasMessagePath(transactions, fromHash, toHash, canonicalizeAddress) {
  const entries = Object.entries(transactions || {});
  const byIncomingHash = new Map();
  const byHash = new Map();
  for (const [key, transaction] of entries) {
    const transactionHash = tonHashToHex(transaction?.hash || key);
    if (!transactionHash) continue;
    byHash.set(transactionHash, transaction);
    const incomingHash = tonHashToHex(transaction?.in_msg?.hash);
    if (incomingHash) byIncomingHash.set(incomingHash, transaction);
  }
  const start = tonHashToHex(fromHash);
  const target = tonHashToHex(toHash);
  if (!start || !target) return false;
  if (start === target) return byHash.has(start);
  const queue = [start];
  const visited = new Set(queue);
  while (queue.length) {
    const currentHash = queue.shift();
    const transaction = byHash.get(currentHash);
    if (!transaction || !successfulOrdinaryTransaction(transaction)) continue;
    const currentAddress = canonicalizeAddress(accountAddress(transaction) || '');
    if (!currentAddress) continue;
    for (const message of Array.isArray(transaction.out_msgs) ? transaction.out_msgs : []) {
      if (message?.bounced === true
          || canonicalizeAddress(message?.source || '') !== currentAddress) continue;
      const messageHash = tonHashToHex(message?.hash);
      const destination = canonicalizeAddress(message?.destination || '');
      const nextTransaction = byIncomingHash.get(messageHash);
      if (!messageHash || !destination || !nextTransaction) continue;
      const nextAddress = canonicalizeAddress(accountAddress(nextTransaction) || '');
      const incoming = nextTransaction.in_msg;
      if (destination !== nextAddress
          || canonicalizeAddress(incoming?.source || '') !== currentAddress
          || canonicalizeAddress(incoming?.destination || '') !== nextAddress) continue;
      const nextHash = tonHashToHex(nextTransaction?.hash);
      if (!nextHash || visited.has(nextHash)) continue;
      if (nextHash === target) return true;
      visited.add(nextHash);
      queue.push(nextHash);
    }
  }
  return false;
}

function verifyJettonNotificationTrace(trace, deposit, jettonWalletAddress, canonicalizeAddress) {
  const traceState = trace?.trace_state || trace?.trace_info?.trace_state;
  const pendingMessages = trace?.trace_info?.pending_messages ?? trace?.pending_messages ?? 0;
  if (!trace || traceState !== 'complete' || trace.is_incomplete === true
      || trace.emulated === true || Number(pendingMessages) !== 0 || trace.warning) {
    return { verified: false, reason: 'trace_incomplete' };
  }
  const transactions = trace.transactions;
  if (!transactions || typeof transactions !== 'object' || Array.isArray(transactions)) {
    return { verified: false, reason: 'transactions_missing' };
  }
  const submittedHash = tonHashToHex(deposit?.tx_hash);
  const expectedOwner = canonicalizeAddress(deposit?.wallet_address);
  const expectedJettonWallet = canonicalizeAddress(jettonWalletAddress);
  const decimals = Number(deposit?.asset_decimals);
  if (!submittedHash || !expectedOwner || !expectedJettonWallet
      || !Number.isInteger(decimals) || decimals < 0 || decimals > 18 || !deposit?.memo) {
    return { verified: false, reason: 'deposit_data_invalid' };
  }
  let expectedAmount;
  let minTime;
  try {
    expectedAmount = decimalToAtomic(deposit.payment_amount || deposit.amount, decimals);
    minTime = Math.floor(Number(deposit.created_at) / 1000) - 60;
    if (expectedAmount <= 0n || !Number.isFinite(minTime)) throw new Error('invalid deposit');
  } catch {
    return { verified: false, reason: 'deposit_data_invalid' };
  }

  const entries = Object.entries(transactions);
  const submittedEntry = entries.find(([key, tx]) =>
    tonHashToHex(key) === submittedHash || tonHashToHex(tx?.hash) === submittedHash
  );
  if (!submittedEntry) return { verified: false, reason: 'submitted_transaction_missing' };
  const [submittedKey, submittedTx] = submittedEntry;
  const submittedTxHash = tonHashToHex(submittedTx?.hash || submittedKey);
  const submittedTime = Number(submittedTx?.utime ?? submittedTx?.now ?? 0);
  if (submittedTxHash !== submittedHash || !successfulOrdinaryTransaction(submittedTx)
      || !Number.isFinite(submittedTime) || submittedTime < minTime) {
    return { verified: false, reason: 'submitted_transaction_not_successful' };
  }

  for (const [recipientKey, recipientTx] of entries) {
    const incoming = recipientTx?.in_msg;
    const recipientHash = tonHashToHex(recipientTx?.hash || recipientKey);
    const recipientAddress = canonicalizeAddress(accountAddress(recipientTx) || '');
    const recipientTime = Number(recipientTx?.utime ?? recipientTx?.now ?? 0);
    if (!recipientHash || recipientAddress !== expectedOwner
        || !successfulOrdinaryTransaction(recipientTx)
        || !Number.isFinite(recipientTime) || recipientTime < minTime
        || recipientTime < submittedTime
        || !Array.isArray(recipientTx.out_msgs) || recipientTx.out_msgs.length !== 0
        || incoming?.bounced === true
        || canonicalizeAddress(incoming?.source || '') !== expectedJettonWallet
        || canonicalizeAddress(incoming?.destination || '') !== expectedOwner) {
      continue;
    }
    const notification = decodeJettonTransferNotification(incoming);
    if (!notification || notification.amount !== expectedAmount.toString()
        || notification.memo !== String(deposit.memo)
        || !canonicalizeAddress(notification.sender)) {
      continue;
    }
    if (!traceHasMessagePath(transactions, submittedHash, recipientHash, canonicalizeAddress)) continue;
    return {
      verified: true,
      senderTransactionHash: submittedHash,
      recipientTransactionHash: recipientHash,
      jettonWalletAddress: expectedJettonWallet,
      amountAtomic: expectedAmount.toString()
    };
  }
  return { verified: false, reason: 'matching_jetton_notification_not_found' };
}

const EVM_TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const EVM_CHAIN_IDS = { ETH: 1n, BNB: 56n, BASE: 8453n };
const EVM_MIN_CONFIRMATIONS = { ETH: 64n, BNB: 21n, BASE: 64n };

function hexBigInt(value) {
  if (typeof value !== 'string' || !/^0x[0-9a-f]+$/i.test(value)) return null;
  try { return BigInt(value); } catch { return null; }
}

function verifyEvmTransaction(data, deposit) {
  const chainId = hexBigInt(data?.chainId);
  const transaction = data?.transaction;
  const receipt = data?.receipt;
  const block = data?.block;
  const expectedChainId = EVM_CHAIN_IDS[deposit?.network];
  if (!expectedChainId || chainId !== expectedChainId) return { verified: false, reason: 'wrong_chain' };
  if (!transaction || !receipt || !block || String(receipt.status).toLowerCase() !== '0x1') {
    return { verified: false, reason: 'transaction_failed_or_missing' };
  }
  const submittedHash = String(deposit?.tx_hash || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(submittedHash)
      || String(transaction.hash || '').replace(/^0x/i, '').toLowerCase() !== submittedHash
      || String(receipt.transactionHash || '').replace(/^0x/i, '').toLowerCase() !== submittedHash) {
    return { verified: false, reason: 'transaction_hash_mismatch' };
  }
  const transactionBlock = hexBigInt(transaction.blockNumber);
  const receiptBlock = hexBigInt(receipt.blockNumber);
  const latestBlock = hexBigInt(data.latestBlock);
  const blockNumber = hexBigInt(block.number);
  const blockTime = hexBigInt(block.timestamp);
  if (transactionBlock === null || receiptBlock === null || latestBlock === null
      || blockNumber === null || blockTime === null
      || transactionBlock !== receiptBlock || transactionBlock !== blockNumber
      || (receipt.blockHash && block.hash && String(receipt.blockHash).toLowerCase() !== String(block.hash).toLowerCase())
      || (transaction.blockHash && block.hash && String(transaction.blockHash).toLowerCase() !== String(block.hash).toLowerCase())) {
    return { verified: false, reason: 'block_data_mismatch' };
  }
  const confirmations = latestBlock - transactionBlock + 1n;
  if (confirmations < EVM_MIN_CONFIRMATIONS[deposit.network]) {
    return { verified: false, reason: 'not_enough_confirmations', confirmations: confirmations.toString() };
  }
  const minTime = Math.floor(Number(deposit?.created_at) / 1000) - 60;
  if (!Number.isFinite(minTime) || Number(blockTime) < minTime) {
    return { verified: false, reason: 'transaction_time_invalid' };
  }

  let decimals;
  let expectedAmount;
  try {
    decimals = ['ETH','BNB'].includes(deposit.asset) ? 18 : Number(deposit.asset_decimals);
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new Error('invalid decimals');
    expectedAmount = decimalToAtomic(deposit.payment_amount || deposit.amount, decimals);
    if (expectedAmount <= 0n) throw new Error('invalid amount');
  } catch {
    return { verified: false, reason: 'amount_invalid' };
  }

  const nativeAsset = (deposit.network === 'ETH' && deposit.asset === 'ETH')
    || (deposit.network === 'BNB' && deposit.asset === 'BNB')
    || (deposit.network === 'BASE' && deposit.asset === 'ETH');
  if (nativeAsset) {
    if (String(transaction.to || '').toLowerCase() !== String(deposit.wallet_address || '').toLowerCase()
        || !['0x', '0x0'].includes(String(transaction.input || '').toLowerCase())
        || hexBigInt(transaction.value) !== expectedAmount) {
      return { verified: false, reason: 'native_transfer_mismatch' };
    }
    return { verified: true, amountAtomic: expectedAmount.toString(), asset: deposit.asset, confirmations: confirmations.toString() };
  }

  if (!['USDT','USDC'].includes(deposit.asset)
      || !/^0x[a-f0-9]{40}$/i.test(String(deposit.token_address || ''))
      || String(transaction.to || '').toLowerCase() !== String(deposit.token_address).toLowerCase()
      || !Array.isArray(receipt.logs)) {
    return { verified: false, reason: 'unsupported_asset_or_contract' };
  }
  const recipientTopic = String(deposit.wallet_address || '').replace(/^0x/i, '').toLowerCase().padStart(64, '0');
  const matchingTransfer = receipt.logs.some(log => {
    const topics = Array.isArray(log.topics) ? log.topics : [];
    if (log.removed === true || String(log.address || '').toLowerCase() !== String(deposit.token_address).toLowerCase()
        || String(topics[0] || '').toLowerCase() !== EVM_TRANSFER_TOPIC
        || String(topics[2] || '').replace(/^0x/i, '').toLowerCase() !== recipientTopic) return false;
    const amount = hexBigInt(log.data);
    return amount !== null && amount === expectedAmount;
  });
  return matchingTransfer
    ? { verified: true, amountAtomic: expectedAmount.toString(), asset: deposit.asset, confirmations: confirmations.toString() }
    : { verified: false, reason: 'erc20_transfer_mismatch' };
}

const SOLANA_MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
const SOLANA_TOKEN_PROGRAM_ID = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';

function decodeBase58Bytes(value) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const raw = String(value || '');
  if (!raw || raw.length > 2000) return null;
  let number = 0n;
  for (const character of raw) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) return null;
    number = number * 58n + BigInt(digit);
  }
  const bytes = [];
  while (number > 0n) {
    bytes.push(Number(number & 255n));
    number >>= 8n;
  }
  bytes.reverse();
  let leadingZeroes = 0;
  while (leadingZeroes < raw.length && raw[leadingZeroes] === '1') leadingZeroes++;
  return Buffer.concat([Buffer.alloc(leadingZeroes), Buffer.from(bytes)]);
}

function encodeBase58Bytes(bytes) {
  const buffer = Buffer.from(bytes);
  let number = buffer.length ? BigInt('0x' + buffer.toString('hex')) : 0n;
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let encoded = '';
  while (number > 0n) {
    const remainder = Number(number % 58n);
    encoded = alphabet[remainder] + encoded;
    number /= 58n;
  }
  for (const byte of buffer) {
    if (byte !== 0) break;
    encoded = '1' + encoded;
  }
  return encoded || '1';
}

function decodeBase58Utf8(value) {
  const bytes = decodeBase58Bytes(value);
  return bytes ? bytes.toString('utf8') : null;
}

function tronBase58ToHex(value) {
  const bytes = decodeBase58Bytes(value);
  if (!bytes || bytes.length !== 25) return null;
  const payload = bytes.subarray(0, 21);
  const checksum = crypto.createHash('sha256').update(
    crypto.createHash('sha256').update(payload).digest()
  ).digest().subarray(0, 4);
  if (!bytes.subarray(21).equals(checksum) || payload[0] !== 0x41) return null;
  return payload.toString('hex');
}

function tronHexToBase58(value) {
  const raw = String(value || '').replace(/^0x/i, '').toLowerCase();
  if (!/^41[a-f0-9]{40}$/.test(raw)) return null;
  const payload = Buffer.from(raw, 'hex');
  const checksum = crypto.createHash('sha256').update(
    crypto.createHash('sha256').update(payload).digest()
  ).digest().subarray(0, 4);
  return encodeBase58Bytes(Buffer.concat([payload, checksum]));
}

function tronAddressHex(value) {
  const raw = String(value || '').trim();
  if (/^41[a-f0-9]{40}$/i.test(raw)) return raw.toLowerCase();
  return tronBase58ToHex(raw);
}

function verifyTronTransaction(transaction, info, latestBlock, deposit) {
  if (deposit?.network !== 'TRX') return { verified: false, reason: 'unsupported_network' };
  const submittedHash = String(deposit?.tx_hash || '').replace(/^0x/i, '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(submittedHash)
      || String(transaction?.txID || '').toLowerCase() !== submittedHash
      || (info?.id && String(info.id).toLowerCase() !== submittedHash)) {
    return { verified: false, reason: 'transaction_hash_mismatch' };
  }
  const results = Array.isArray(transaction?.ret) ? transaction.ret : [];
  if (!results.length || results.some(item => item?.contractRet !== 'SUCCESS')) {
    return { verified: false, reason: 'transaction_failed' };
  }
  const blockNumber = Number(info?.blockNumber);
  const currentBlock = Number(latestBlock);
  const blockTime = Number(info?.blockTimeStamp);
  const minTime = Number(deposit?.created_at) - 60000;
  if (!Number.isSafeInteger(blockNumber) || !Number.isSafeInteger(currentBlock)
      || !Number.isFinite(blockTime) || !Number.isFinite(minTime) || blockTime < minTime) {
    return { verified: false, reason: 'block_data_invalid' };
  }
  const confirmations = currentBlock - blockNumber + 1;
  if (confirmations < 19) return { verified: false, reason: 'not_enough_confirmations', confirmations };

  const contracts = Array.isArray(transaction?.raw_data?.contract) ? transaction.raw_data.contract : [];
  if (deposit.asset === 'TRX') {
    const expectedRecipient = tronAddressHex(deposit.wallet_address);
    if (!expectedRecipient) return { verified: false, reason: 'recipient_invalid' };
    let expectedAmount;
    try {
      expectedAmount = decimalToAtomic(deposit.payment_amount || deposit.amount, 6);
    } catch {
      return { verified: false, reason: 'amount_invalid' };
    }
    const matched = contracts.some(contract => {
      if (contract?.type !== 'TransferContract') return false;
      const value = contract.parameter?.value || {};
      try {
        return tronAddressHex(value.to_address) === expectedRecipient
          && BigInt(String(value.amount)) === expectedAmount;
      } catch {
        return false;
      }
    });
    return matched
      ? { verified: true, amountAtomic: expectedAmount.toString(), asset: 'TRX', confirmations }
      : { verified: false, reason: 'native_transfer_mismatch' };
  }

  if (!['USDT','USDC'].includes(deposit.asset)) return { verified: false, reason: 'unsupported_asset' };
  const expectedContract = tronAddressHex(deposit.token_address);
  const expectedRecipient = tronAddressHex(deposit.wallet_address);
  const decimals = Number(deposit.asset_decimals);
  if (!expectedContract || !expectedRecipient || !Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    return { verified: false, reason: 'token_configuration_invalid' };
  }
  let expectedAmount;
  try {
    expectedAmount = decimalToAtomic(deposit.payment_amount || deposit.amount, decimals);
  } catch {
    return { verified: false, reason: 'amount_invalid' };
  }
  if (info?.receipt?.result !== 'SUCCESS') return { verified: false, reason: 'contract_execution_failed' };

  const trigger = contracts.find(contract => contract?.type === 'TriggerSmartContract'
    && tronAddressHex(contract.parameter?.value?.contract_address) === expectedContract
    && /^(?:a9059cbb|23b872dd)/i.test(String(contract.parameter?.value?.data || '')));
  if (!trigger) return { verified: false, reason: 'trc20_contract_call_mismatch' };

  const transferTopic = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const recipientTopic = expectedRecipient.slice(2);
  const logs = Array.isArray(info?.log) ? info.log : [];
  const matched = logs.some(log => {
    const topics = Array.isArray(log?.topics) ? log.topics : [];
    const contractAddress = tronAddressHex(log?.address);
    const topic0 = String(topics[0] || '').replace(/^0x/i, '').toLowerCase();
    const topic2 = String(topics[2] || '').replace(/^0x/i, '').toLowerCase();
    const data = String(log?.data || '').replace(/^0x/i, '');
    if (contractAddress !== expectedContract || topic0 !== transferTopic
        || topic2.slice(-40) !== recipientTopic) return false;
    try { return BigInt('0x' + data) === expectedAmount; } catch { return false; }
  });
  return matched
    ? { verified: true, amountAtomic: expectedAmount.toString(), asset: deposit.asset, confirmations }
    : { verified: false, reason: 'trc20_transfer_mismatch' };
}

function solanaMemoMatches(instructions, expectedMemo) {
  if (!Array.isArray(instructions) || !expectedMemo) return false;
  return instructions.some(instruction => {
    if (instruction?.programId !== SOLANA_MEMO_PROGRAM_ID) return false;
    const parsed = instruction.parsed;
    const memo = typeof parsed === 'string'
      ? parsed
      : typeof instruction.data === 'string' ? decodeBase58Utf8(instruction.data) : null;
    return memo === String(expectedMemo);
  });
}

function verifySolanaTransaction(statusResult, transactionResult, deposit) {
  const signatureStatus = statusResult?.value?.[0];
  if (!signatureStatus || signatureStatus.confirmationStatus !== 'finalized' || signatureStatus.err !== null) {
    return { verified: false, reason: 'signature_not_finalized' };
  }
  if (!transactionResult || transactionResult.meta?.err !== null) {
    return { verified: false, reason: 'transaction_failed_or_missing' };
  }
  const signatures = transactionResult.transaction?.signatures;
  if (!Array.isArray(signatures) || !signatures.includes(String(deposit?.tx_hash || ''))) {
    return { verified: false, reason: 'signature_mismatch' };
  }
  const blockTime = Number(transactionResult.blockTime);
  const minTime = Math.floor(Number(deposit?.created_at) / 1000) - 60;
  const statusSlot = Number(signatureStatus.slot);
  const transactionSlot = Number(transactionResult.slot);
  if (!Number.isFinite(blockTime) || !Number.isFinite(minTime) || blockTime < minTime
      || (Number.isFinite(statusSlot) && Number.isFinite(transactionSlot) && statusSlot !== transactionSlot)) {
    return { verified: false, reason: 'transaction_time_invalid' };
  }
  const message = transactionResult.transaction?.message;
  const instructions = message?.instructions;
  if (!solanaMemoMatches(instructions, deposit.memo)) {
    return { verified: false, reason: 'memo_mismatch' };
  }

  let expectedAmount;
  try {
    const decimals = deposit.asset === 'SOL' ? 9 : Number(deposit.asset_decimals);
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new Error('invalid decimals');
    expectedAmount = decimalToAtomic(deposit.payment_amount || deposit.amount, decimals);
    if (expectedAmount <= 0n) throw new Error('invalid amount');
  } catch {
    return { verified: false, reason: 'amount_invalid' };
  }

  if (deposit.network !== 'SOL') return { verified: false, reason: 'unsupported_network' };
  if (deposit.asset === 'SOL') {
    const matchingTransfer = instructions.some(instruction => {
      if (instruction?.program !== 'system' || instruction?.parsed?.type !== 'transfer') return false;
      const info = instruction.parsed.info || {};
      try {
        return info.destination === deposit.wallet_address
          && BigInt(String(info.lamports)) === expectedAmount;
      } catch {
        return false;
      }
    });
    return matchingTransfer
      ? { verified: true, amountAtomic: expectedAmount.toString(), asset: 'SOL' }
      : { verified: false, reason: 'native_transfer_mismatch' };
  }

  if (!['USDT','USDC'].includes(deposit.asset)
      || typeof deposit.token_address !== 'string' || !deposit.token_address) {
    return { verified: false, reason: 'unsupported_asset' };
  }
  const accountKeys = Array.isArray(message?.accountKeys)
    ? message.accountKeys.map(key => typeof key === 'string' ? key : key?.pubkey)
    : [];
  const preBalances = Array.isArray(transactionResult.meta?.preTokenBalances) ? transactionResult.meta.preTokenBalances : [];
  const postBalances = Array.isArray(transactionResult.meta?.postTokenBalances) ? transactionResult.meta.postTokenBalances : [];

  const matchingTokenTransfer = instructions.some(instruction => {
    if (instruction?.program !== 'spl-token' || instruction?.programId !== SOLANA_TOKEN_PROGRAM_ID
        || !['transfer','transferChecked'].includes(instruction?.parsed?.type)) return false;
    const info = instruction.parsed.info || {};
    const amountText = info.amount ?? info.tokenAmount?.amount;
    if (String(info.mint || deposit.token_address) !== deposit.token_address
        || String(amountText ?? '') !== expectedAmount.toString()
        || (info.tokenAmount?.decimals !== undefined && Number(info.tokenAmount.decimals) !== Number(deposit.asset_decimals))) {
      return false;
    }
    const destinationIndex = accountKeys.indexOf(info.destination);
    if (destinationIndex < 0) return false;
    const post = postBalances.find(balance => Number(balance.accountIndex) === destinationIndex
      && balance.mint === deposit.token_address && balance.owner === deposit.wallet_address);
    if (!post || Number(post.uiTokenAmount?.decimals) !== Number(deposit.asset_decimals)) return false;
    const pre = preBalances.find(balance => Number(balance.accountIndex) === destinationIndex
      && balance.mint === deposit.token_address && balance.owner === deposit.wallet_address);
    try {
      const before = BigInt(String(pre?.uiTokenAmount?.amount || '0'));
      const after = BigInt(String(post.uiTokenAmount?.amount));
      return after - before === expectedAmount;
    } catch {
      return false;
    }
  });

  return matchingTokenTransfer
    ? { verified: true, amountAtomic: expectedAmount.toString(), asset: deposit.asset }
    : { verified: false, reason: 'spl_token_transfer_mismatch' };
}

function accountAddress(transaction) {
  const account = transaction?.account;
  const candidates = [
    typeof account === 'string' ? account : null,
    account?.address,
    account?.account_address,
    transaction?.address?.account_address,
    transaction?.address?.address,
    typeof transaction?.address === 'string' ? transaction.address : null,
    transaction?.account_address
  ];
  return candidates.find(value => typeof value === 'string' && value.trim()) || null;
}

function successfulOrdinaryTransaction(transaction) {
  if (!transaction || typeof transaction !== 'object') return false;

  // Current TonAPI v2 Transaction model.
  if (typeof transaction.success === 'boolean'
      || transaction.compute_phase || transaction.action_phase
      || transaction.transaction_type) {
    return transaction.success === true
      && transaction.aborted === false
      && transaction.compute_phase?.success === true
      && transaction.compute_phase?.skipped !== true
      && (!transaction.action_phase || transaction.action_phase.success === true)
      && (!transaction.transaction_type || transaction.transaction_type === 'TransOrd');
  }

  // Compatibility with older TonAPI transaction representations.
  const description = transaction.description;
  const compute = description?.compute_ph;
  const action = description?.action;
  return description?.aborted === false
    && compute?.skipped === false
    && compute?.success === true
    && action?.success === true;
}

function normalizeTonApiTrace(trace) {
  if (!trace || typeof trace !== 'object' || Array.isArray(trace)) return null;

  // Legacy/alternate response shape already used by the verifier.
  if (trace.transactions && typeof trace.transactions === 'object' && !Array.isArray(trace.transactions)) {
    return trace;
  }

  const transactions = Object.create(null);
  let complete = true;
  let transactionCount = 0;
  const visited = new Set();

  function visit(node, depth = 0) {
    if (!node || typeof node !== 'object' || Array.isArray(node) || depth > 64 || visited.has(node)) {
      complete = false;
      return;
    }
    visited.add(node);

    if (node.emulated === true || node.is_incomplete === true || node.is_finalized === false || node.warning) {
      complete = false;
    }
    if (node.trace_state && node.trace_state !== 'complete') complete = false;
    if (Number(node.pending_messages ?? node.trace_info?.pending_messages ?? 0) !== 0) complete = false;

    const transaction = node.transaction;
    if (!transaction || typeof transaction !== 'object' || Array.isArray(transaction)) {
      complete = false;
    } else {
      const hash = tonHashToHex(transaction.hash);
      if (!hash || Object.prototype.hasOwnProperty.call(transactions, hash)) {
        complete = false;
      } else {
        transactions[hash] = transaction;
        transactionCount++;
      }
      if (transaction.success !== true || transaction.aborted !== false
          || transaction.compute_phase?.success !== true
          || transaction.compute_phase?.skipped === true
          || (transaction.action_phase && transaction.action_phase.success !== true)) {
        complete = false;
      }
    }

    const children = node.children === undefined || node.children === null ? [] : node.children;
    if (!Array.isArray(children)) {
      complete = false;
      return;
    }
    for (const child of children) visit(child, depth + 1);
  }

  visit(trace);
  if (transactionCount === 0) complete = false;

  // A trace is not complete while any internal outgoing message has no
  // corresponding processed transaction inside the returned trace tree.
  const incomingMessageHashes = new Set();
  for (const transaction of Object.values(transactions)) {
    const incomingHash = tonHashToHex(transaction?.in_msg?.hash);
    if (incomingHash) incomingMessageHashes.add(incomingHash);
  }
  for (const transaction of Object.values(transactions)) {
    const outgoing = Array.isArray(transaction?.out_msgs) ? transaction.out_msgs : [];
    for (const message of outgoing) {
      if (message?.msg_type !== 'int_msg') continue;
      const messageHash = tonHashToHex(message?.hash);
      if (!messageHash || !incomingMessageHashes.has(messageHash)) complete = false;
    }
  }

  return {
    trace_state: complete ? 'complete' : 'incomplete',
    pending_messages: 0,
    transactions,
    emulated: trace.emulated === true,
    warning: trace.warning || undefined
  };
}

function decimalToAtomic(value, decimals = 9) {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new Error('invalid decimals');
  const match = String(value).match(/^(0|[1-9][0-9]{0,11})(?:\.([0-9]+))?$/);
  if (!match || (match[2] || '').length > decimals) throw new Error('invalid decimal amount');
  const fraction = (match[2] || '').padEnd(decimals, '0');
  return BigInt(match[1]) * (10n ** BigInt(decimals)) + BigInt(fraction || '0');
}

function verifyNativeGramTrace(trace, deposit, canonicalizeAddress) {
  const traceState = trace?.trace_state || trace?.trace_info?.trace_state;
  const pendingMessages = trace?.trace_info?.pending_messages ?? trace?.pending_messages ?? 0;
  if (!trace || traceState !== 'complete' || trace.is_incomplete === true
      || trace.emulated === true || Number(pendingMessages) !== 0 || trace.warning) {
    return { verified: false, reason: 'trace_incomplete' };
  }

  const transactions = trace.transactions;
  if (!transactions || typeof transactions !== 'object' || Array.isArray(transactions)) {
    return { verified: false, reason: 'transactions_missing' };
  }

  const submittedHash = tonHashToHex(deposit?.tx_hash);
  const expectedAddress = canonicalizeAddress(deposit?.wallet_address);
  if (!submittedHash || !expectedAddress || !deposit?.memo) {
    return { verified: false, reason: 'deposit_data_invalid' };
  }

  let amountAtomic;
  let minTime;
  try {
    amountAtomic = decimalToAtomic(deposit.payment_amount || deposit.amount, 9);
    minTime = Math.floor(Number(deposit.created_at) / 1000) - 60;
    if (amountAtomic <= 0n || !Number.isFinite(minTime)) throw new Error('invalid deposit');
  } catch {
    return { verified: false, reason: 'deposit_data_invalid' };
  }

  const entries = Object.entries(transactions);
  const submittedEntry = entries.find(([key, tx]) =>
    tonHashToHex(key) === submittedHash || tonHashToHex(tx?.hash) === submittedHash
  );
  if (!submittedEntry) return { verified: false, reason: 'submitted_transaction_missing' };

  function validTransferMessage(message, expectedSource) {
    return !!message
      && tonHashToHex(message.hash) !== null
      && canonicalizeAddress(message.source || '') === expectedSource
      && canonicalizeAddress(message.destination || '') === expectedAddress
      && String(message.value ?? '') === amountAtomic.toString()
      && message.bounced !== true
      && (!message.msg_type || message.msg_type === 'int_msg')
      && decodeTonTextComment(message) === String(deposit.memo);
  }

  // Find an exact sender -> deposit-wallet message and its processed recipient transaction.
  // The submitted hash may identify either transaction in the transfer's trace.
  for (const [senderKey, senderTx] of entries) {
    const senderHash = tonHashToHex(senderTx?.hash || senderKey);
    const senderAddress = canonicalizeAddress(accountAddress(senderTx) || '');
    const senderTime = Number(senderTx?.utime ?? senderTx?.now ?? 0);
    if (!senderHash || !senderAddress || !successfulOrdinaryTransaction(senderTx)
        || !Number.isFinite(senderTime) || senderTime < minTime) {
      continue;
    }

    const outboundMessages = Array.isArray(senderTx.out_msgs) ? senderTx.out_msgs : [];
    for (const outbound of outboundMessages) {
      if (!validTransferMessage(outbound, senderAddress)) continue;
      const messageHash = tonHashToHex(outbound.hash);

      const recipientEntry = entries.find(([, recipientTx]) => {
        const incoming = recipientTx?.in_msg;
        return canonicalizeAddress(accountAddress(recipientTx) || '') === expectedAddress
          && tonHashToHex(incoming?.hash) === messageHash;
      });
      if (!recipientEntry) continue;

      const [recipientKey, recipientTx] = recipientEntry;
      const incoming = recipientTx.in_msg;
      const recipientHash = tonHashToHex(recipientTx?.hash || recipientKey);
      const recipientTime = Number(recipientTx?.utime ?? recipientTx?.now ?? 0);
      if (!recipientHash || !successfulOrdinaryTransaction(recipientTx)
          || !Number.isFinite(recipientTime) || recipientTime < senderTime || recipientTime < minTime
          || !validTransferMessage(incoming, senderAddress)) {
        continue;
      }

      if (senderHash !== submittedHash && recipientHash !== submittedHash) continue;
      return {
        verified: true,
        senderTransactionHash: senderHash,
        recipientTransactionHash: recipientHash,
        amountAtomic: amountAtomic.toString()
      };
    }
  }

  return { verified: false, reason: 'matching_successful_transfer_not_found' };
}
module.exports = { tonHashToHex, decodeTonTextComment, decodeJettonTransferNotification, decodeTonStackAddress, traceHasMessagePath, normalizeTonApiTrace, verifyJettonNotificationTrace, verifySolanaTransaction, verifyEvmTransaction, verifyTronTransaction, tronBase58ToHex, tronHexToBase58, decodeBase58Utf8, successfulOrdinaryTransaction, decimalToAtomic, verifyNativeGramTrace };
