'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { Address, beginCell } = require('@ton/core');
const { verifyNativeGramTrace, decodeTonTextComment, decodeJettonTransferNotification, decodeTonStackAddress, verifyJettonNotificationTrace, traceHasMessagePath, verifySolanaTransaction, verifyEvmTransaction, verifyTronTransaction, tronBase58ToHex, tronHexToBase58, decodeBase58Utf8, decimalToAtomic } = require('./ton-raw-deposit-verifier');

const senderAddress = '0:' + '1'.repeat(64);
const recipientAddress = '0:' + '2'.repeat(64);
const senderHash = '11'.repeat(32);
const recipientHash = '22'.repeat(32);
const messageHash = '33'.repeat(32);
const senderHashBase64 = Buffer.from(senderHash, 'hex').toString('base64');
const recipientHashBase64 = Buffer.from(recipientHash, 'hex').toString('base64');
const messageHashBase64 = Buffer.from(messageHash, 'hex').toString('base64');
const memo = 'BM-TEST-9F21';
const body = beginCell().storeUint(0, 32).storeStringTail(memo).endCell().toBoc().toString('base64');
const canonicalizeAddress = value => value || null;

function successfulTransaction(hash, account, utime, extra = {}) {
  return {
    hash: Buffer.from(hash, 'hex').toString('base64'),
    account,
    utime,
    description: {
      aborted: false,
      compute_ph: { skipped: false, success: true },
      action: { success: true }
    },
    ...extra
  };
}

function fixture() {
  const outbound = {
    hash: messageHashBase64,
    source: senderAddress,
    destination: recipientAddress,
    value: '1250000000',
    bounced: false,
    msg_type: 'int_msg',
    msg_data: { body }
  };
  const sender = successfulTransaction(senderHash, senderAddress, 1700000001, { out_msgs: [outbound] });
  const recipient = successfulTransaction(recipientHash, recipientAddress, 1700000002, {
    in_msg: { ...outbound }
  });
  return {
    trace: {
      trace_state: 'complete',
      is_incomplete: false,
      emulated: false,
      trace_info: { pending_messages: 0 },
      transactions: {
        [senderHashBase64]: sender,
        [recipientHashBase64]: recipient
      }
    },
    deposit: {
      tx_hash: senderHash,
      wallet_address: recipientAddress,
      payment_amount: '1.25',
      amount: '1.25',
      memo,
      created_at: 1700000000000
    }
  };
}

test('decodes a raw TON text comment from the message BOC', () => {
  assert.equal(decodeTonTextComment({ msg_data: { body } }), memo);
  assert.equal(decodeTonTextComment({ msg_data: { body: 'not-a-boc' } }), null);
});

test('decodes a raw TEP-74 transfer notification and forwarded memo', () => {
  const forwardPayload = beginCell().storeUint(0, 32).storeStringTail(memo).endCell();
  const notification = beginCell()
    .storeUint(0x7362d09c, 32)
    .storeUint(17, 64)
    .storeCoins(2500000n)
    .storeAddress(Address.parse(senderAddress))
    .storeBit(1)
    .storeRef(forwardPayload)
    .endCell()
    .toBoc()
    .toString('base64');
  const parsed = decodeJettonTransferNotification({ msg_data: { body: notification } });
  assert.deepEqual(parsed, {
    queryId: '17',
    amount: '2500000',
    sender: senderAddress,
    memo
  });
});

test('rejects a non-notification Jetton body', () => {
  const body = beginCell().storeUint(0x178d4519, 32).endCell().toBoc().toString('base64');
  assert.equal(decodeJettonTransferNotification({ msg_data: { body } }), null);
});

test('converts decimal GRAM amount to exact nanograms', () => {
  assert.equal(decimalToAtomic('1.25').toString(), '1250000000');
  assert.equal(decimalToAtomic('0.000000001').toString(), '1');
  assert.equal(decimalToAtomic('0.000000000000000001', 18).toString(), '1');
  assert.throws(() => decimalToAtomic('1.0000000001'));
});

function encodeBase58(bytes) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let number = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let encoded = '';
  while (number > 0n) {
    const remainder = Number(number % 58n);
    encoded = alphabet[remainder] + encoded;
    number /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    encoded = '1' + encoded;
  }
  return encoded || '1';
}
const solanaSignature = encodeBase58(Buffer.alloc(64, 1));
const tronOwnerHex = '41' + '2'.repeat(40);
const tronSenderHex = '41' + '3'.repeat(40);
const tronTokenHex = '41' + '4'.repeat(40);
const tronOwner = tronHexToBase58(tronOwnerHex);
const tronToken = tronHexToBase58(tronTokenHex);
const tronHash = 'cd'.repeat(32);
const tronTransferTopic = 'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

function tronFixture(asset = 'TRX') {
  const deposit = {
    network: 'TRX', asset, wallet_address: tronOwner, tx_hash: tronHash,
    amount: asset === 'TRX' ? '1.5' : '2.5',
    payment_amount: asset === 'TRX' ? '1.5' : '2.5',
    created_at: 1700000000000,
    ...(asset === 'TRX' ? {} : { token_address: tronToken, asset_decimals: 6 })
  };
  const transaction = {
    txID: tronHash,
    ret: [{ contractRet: 'SUCCESS' }],
    raw_data: {
      contract: asset === 'TRX'
        ? [{ type: 'TransferContract', parameter: { value: { to_address: tronOwnerHex, amount: 1500000 } } }]
        : [{ type: 'TriggerSmartContract', parameter: { value: { contract_address: tronTokenHex, data: 'a9059cbb' + '0'.repeat(128) } } }]
    }
  };
  const info = {
    id: tronHash,
    blockNumber: 100,
    blockTimeStamp: 1700000001000,
    ...(asset === 'TRX' ? {} : {
      receipt: { result: 'SUCCESS' },
      log: [{
        address: tronTokenHex,
        topics: [
          tronTransferTopic,
          '0x' + '0'.repeat(24) + tronSenderHex.slice(2),
          '0x' + '0'.repeat(24) + tronOwnerHex.slice(2)
        ],
        data: '0x' + (2500000n).toString(16).padStart(64, '0')
      }]
    })
  };
  return { deposit, transaction, info, latestBlock: 120 };
}

test('round-trips TRON Base58Check addresses and rejects invalid checksums', () => {
  assert.equal(tronBase58ToHex(tronOwner), tronOwnerHex);
  assert.equal(tronHexToBase58(tronOwnerHex), tronOwner);
  assert.equal(tronBase58ToHex(tronOwner.slice(0, -1) + '1'), null);
});

test('verifies a native TRX transfer with exact recipient, SUN amount and solidified confirmations', () => {
  const fixture = tronFixture('TRX');
  const result = verifyTronTransaction(fixture.transaction, fixture.info, fixture.latestBlock, fixture.deposit);
  assert.equal(result.verified, true, JSON.stringify(result));
  assert.equal(result.amountAtomic, '1500000');
});

test('verifies a TRC-20 transfer by contract address, Transfer log, recipient and exact amount', () => {
  const fixture = tronFixture('USDT');
  const result = verifyTronTransaction(fixture.transaction, fixture.info, fixture.latestBlock, fixture.deposit);
  assert.equal(result.verified, true, JSON.stringify(result));
  assert.equal(result.amountAtomic, '2500000');
});

test('rejects TRON transfers with an incorrect recipient or insufficient confirmations', () => {
  const wrongRecipient = tronFixture('TRX');
  wrongRecipient.transaction.raw_data.contract[0].parameter.value.to_address = tronSenderHex;
  assert.equal(verifyTronTransaction(wrongRecipient.transaction, wrongRecipient.info, wrongRecipient.latestBlock, wrongRecipient.deposit).verified, false);
  const shallow = tronFixture('TRX');
  assert.equal(verifyTronTransaction(shallow.transaction, shallow.info, 110, shallow.deposit).verified, false);
});

const evmHash = 'ab'.repeat(32);
const evmOwner = '0x' + '1'.repeat(40);
const evmToken = '0x' + '2'.repeat(40);
const evmBlockHash = '0x' + '3'.repeat(64);
const evmTransferTopic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

function evmFixture(asset = 'ETH') {
  const native = ['ETH','BNB'].includes(asset);
  const deposit = {
    network: 'ETH', asset, wallet_address: evmOwner, tx_hash: evmHash,
    amount: native ? '1' : '2.5',
    payment_amount: native ? '1' : '2.5',
    created_at: 1700000000000,
    ...(!native ? { token_address: evmToken, asset_decimals: 6 } : {})
  };
  const transaction = {
    hash: '0x' + evmHash,
    to: native ? evmOwner : evmToken,
    input: native ? '0x' : '0xa9059cbb',
    value: native ? '0xde0b6b3a7640000' : '0x0',
    blockNumber: '0x100',
    blockHash: evmBlockHash
  };
  const receipt = {
    transactionHash: '0x' + evmHash,
    blockNumber: '0x100',
    blockHash: evmBlockHash,
    status: '0x1',
    logs: native ? [] : [{
      address: evmToken,
      removed: false,
      topics: [
        evmTransferTopic,
        '0x' + '0'.repeat(24) + '4'.repeat(40),
        '0x' + '0'.repeat(24) + evmOwner.slice(2)
      ],
      data: '0x' + (2500000n).toString(16).padStart(64, '0')
    }]
  };
  return {
    deposit,
    data: {
      chainId: '0x1',
      transaction,
      receipt,
      latestBlock: '0x140',
      block: { number: '0x100', hash: evmBlockHash, timestamp: '0x6553f101' }
    }
  };
}

test('verifies a finalized native ETH transfer with exact chain, destination, amount and confirmations', () => {
  const fixture = evmFixture('ETH');
  const result = verifyEvmTransaction(fixture.data, fixture.deposit);
  assert.equal(result.verified, true, JSON.stringify(result));
  assert.equal(result.amountAtomic, '1000000000000000000');
});

test('checks BNB and Base chain IDs and their higher confirmation thresholds', () => {
  const bnb = evmFixture('BNB');
  bnb.deposit.network = 'BNB';
  bnb.data.chainId = '0x38';
  bnb.data.latestBlock = '0x114';
  assert.equal(verifyEvmTransaction(bnb.data, bnb.deposit).verified, true);

  const base = evmFixture('ETH');
  base.deposit.network = 'BASE';
  base.data.chainId = '0x2105';
  base.data.latestBlock = '0x13f';
  assert.equal(verifyEvmTransaction(base.data, base.deposit).verified, true);
});

test('verifies an ERC-20 transfer by contract, recipient topic and exact raw amount', () => {
  const fixture = evmFixture('USDT');
  const result = verifyEvmTransaction(fixture.data, fixture.deposit);
  assert.equal(result.verified, true, JSON.stringify(result));
  assert.equal(result.amountAtomic, '2500000');
});

test('rejects EVM transactions on the wrong chain, with too few confirmations or wrong token recipient', () => {
  const wrongChain = evmFixture('ETH');
  wrongChain.data.chainId = '0x38';
  assert.equal(verifyEvmTransaction(wrongChain.data, wrongChain.deposit).verified, false);
  const shallow = evmFixture('ETH');
  shallow.data.latestBlock = '0x105';
  assert.equal(verifyEvmTransaction(shallow.data, shallow.deposit).verified, false);
  const wrongRecipient = evmFixture('USDT');
  wrongRecipient.data.receipt.logs[0].topics[2] = '0x' + '0'.repeat(64);
  assert.equal(verifyEvmTransaction(wrongRecipient.data, wrongRecipient.deposit).verified, false);
});


const solanaOwner = 'Vote111111111111111111111111111111111111111';
const solanaTokenAccount = '11111111111111111111111111111111';
const solanaUsdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const solanaMemoInstruction = {
  program: 'spl-memo',
  programId: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
  parsed: memo
};
const solanaStatus = { value: [{ confirmationStatus: 'finalized', err: null }] };

function solanaNativeFixture() {
  return {
    status: structuredClone(solanaStatus),
    transaction: {
      blockTime: 1700000001,
      meta: { err: null },
      transaction: {
        signatures: [solanaSignature],
        message: {
          accountKeys: [solanaOwner, '11111111111111111111111111111111'],
          instructions: [
            structuredClone(solanaMemoInstruction),
            { program: 'system', programId: '11111111111111111111111111111111',
              parsed: { type: 'transfer', info: { source: '11111111111111111111111111111111', destination: solanaOwner, lamports: '1500000000' } } }
          ]
        }
      }
    },
    deposit: {
      network: 'SOL', asset: 'SOL', wallet_address: solanaOwner, tx_hash: solanaSignature,
      amount: '1.5', payment_amount: '1.5', memo, created_at: 1700000000000
    }
  };
}

test('verifies a finalized native SOL transfer with exact destination, lamports and memo', () => {
  const fixture = solanaNativeFixture();
  const result = verifySolanaTransaction(fixture.status, fixture.transaction, fixture.deposit);
  assert.equal(result.verified, true);
  assert.equal(result.amountAtomic, '1500000000');
});

test('rejects non-finalized Solana transactions and mismatched memo', () => {
  const fixture = solanaNativeFixture();
  fixture.status.value[0].confirmationStatus = 'confirmed';
  assert.equal(verifySolanaTransaction(fixture.status, fixture.transaction, fixture.deposit).verified, false);
  fixture.status.value[0].confirmationStatus = 'finalized';
  fixture.transaction.transaction.message.instructions[0].parsed = 'WRONG-MEMO';
  assert.equal(verifySolanaTransaction(fixture.status, fixture.transaction, fixture.deposit).verified, false);
});

test('verifies SPL token amount using mint, destination owner and token-balance delta', () => {
  const deposit = {
    network: 'SOL', asset: 'USDC', wallet_address: solanaOwner, token_address: solanaUsdcMint,
    asset_decimals: 6, tx_hash: solanaSignature, amount: '2.5', payment_amount: '2.5',
    memo, created_at: 1700000000000
  };
  const transaction = {
    blockTime: 1700000001,
    meta: {
      err: null,
      preTokenBalances: [{ accountIndex: 1, mint: solanaUsdcMint, owner: solanaOwner, uiTokenAmount: { amount: '0', decimals: 6 } }],
      postTokenBalances: [{ accountIndex: 1, mint: solanaUsdcMint, owner: solanaOwner, uiTokenAmount: { amount: '2500000', decimals: 6 } }]
    },
    transaction: {
      signatures: [solanaSignature],
      message: {
        accountKeys: [solanaOwner, solanaTokenAccount],
        instructions: [
          structuredClone(solanaMemoInstruction),
          { program: 'spl-token', programId: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
            parsed: { type: 'transferChecked', info: {
              source: '11111111111111111111111111111111', destination: solanaTokenAccount,
              mint: solanaUsdcMint, tokenAmount: { amount: '2500000', decimals: 6 }
            } } }
        ]
      }
    }
  };
  const result = verifySolanaTransaction(solanaStatus, transaction, deposit);
  assert.equal(result.verified, true, JSON.stringify(result));
  assert.equal(result.amountAtomic, '2500000');
});

test('rejects an SPL transfer with the wrong mint or owner', () => {
  const deposit = {
    network: 'SOL', asset: 'USDC', wallet_address: solanaOwner, token_address: solanaUsdcMint,
    asset_decimals: 6, tx_hash: solanaSignature, amount: '2.5', payment_amount: '2.5',
    memo, created_at: 1700000000000
  };
  const transaction = {
    blockTime: 1700000001,
    meta: {
      err: null, preTokenBalances: [],
      postTokenBalances: [{ accountIndex: 1, mint: solanaUsdcMint, owner: solanaOwner, uiTokenAmount: { amount: '2500000', decimals: 6 } }]
    },
    transaction: {
      signatures: [solanaSignature],
      message: { accountKeys: ['11111111111111111111111111111111', solanaTokenAccount], instructions: [
        structuredClone(solanaMemoInstruction),
        { program: 'spl-token', programId: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
          parsed: { type: 'transferChecked', info: { destination: solanaTokenAccount, mint: 'WrongMint', tokenAmount: { amount: '2500000', decimals: 6 } } } }
      ] }
    }
  };
  assert.equal(verifySolanaTransaction(solanaStatus, transaction, deposit).verified, false);
});

test('decodes base58 memo bytes', () => {
  const encoded = encodeBase58(Buffer.from(memo, 'utf8'));
  assert.equal(decodeBase58Utf8(encoded), memo);
  assert.equal(decodeBase58Utf8(''), null);
});

test('decodes the jetton wallet address returned in a TonAPI stack cell', () => {
  const cell = beginCell().storeAddress(Address.parse(recipientAddress)).endCell().toBoc().toString('base64');
  assert.equal(decodeTonStackAddress({ type: 'slice', slice: cell }), recipientAddress);
  assert.equal(decodeTonStackAddress({ type: 'num', num: '1' }), null);
});

function jettonFixture() {
  const ownerJettonWallet = '0:' + '3'.repeat(64);
  const senderJettonWallet = '0:' + '4'.repeat(64);
  const firstMessageHash = '44'.repeat(32);
  const notificationHash = '55'.repeat(32);
  const firstMessageHashBase64 = Buffer.from(firstMessageHash, 'hex').toString('base64');
  const notificationHashBase64 = Buffer.from(notificationHash, 'hex').toString('base64');
  const forwardPayload = beginCell().storeUint(0, 32).storeStringTail(memo).endCell();
  const notificationBody = beginCell()
    .storeUint(0x7362d09c, 32)
    .storeUint(81, 64)
    .storeCoins(2500000n)
    .storeAddress(Address.parse(senderAddress))
    .storeBit(1)
    .storeRef(forwardPayload)
    .endCell()
    .toBoc()
    .toString('base64');
  const firstMessage = {
    hash: firstMessageHashBase64,
    source: senderAddress,
    destination: ownerJettonWallet,
    value: '10000000',
    msg_type: 'int_msg'
  };
  const notification = {
    hash: notificationHashBase64,
    source: ownerJettonWallet,
    destination: recipientAddress,
    value: '1',
    msg_type: 'int_msg',
    msg_data: { body: notificationBody }
  };
  const sender = successfulTransaction(senderHash, senderAddress, 1700000001, { out_msgs: [firstMessage] });
  const jettonWallet = successfulTransaction('66'.repeat(32), ownerJettonWallet, 1700000002, {
    in_msg: firstMessage,
    out_msgs: [notification]
  });
  const recipient = successfulTransaction(recipientHash, recipientAddress, 1700000003, {
    in_msg: notification,
    out_msgs: []
  });
  return {
    ownerJettonWallet,
    senderJettonWallet,
    trace: {
      trace_state: 'complete',
      is_incomplete: false,
      emulated: false,
      trace_info: { pending_messages: 0 },
      transactions: {
        [senderHashBase64]: sender,
        [Buffer.from('66'.repeat(32), 'hex').toString('base64')]: jettonWallet,
        [recipientHashBase64]: recipient
      }
    },
    deposit: {
      tx_hash: senderHash,
      wallet_address: recipientAddress,
      payment_amount: '2.5',
      amount: '2.5',
      asset_decimals: 6,
      memo,
      created_at: 1700000000000
    }
  };
}

test('verifies a TEP-74 notification only from the configured owner jetton wallet', () => {
  const { ownerJettonWallet, trace, deposit } = jettonFixture();
  const result = verifyJettonNotificationTrace(trace, deposit, ownerJettonWallet, canonicalizeAddress);
  assert.equal(result.verified, true);
  assert.equal(result.amountAtomic, '2500000');
  assert.equal(result.recipientTransactionHash, recipientHash);
});

test('rejects a Jetton notification from an untrusted wallet contract', () => {
  const { trace, deposit } = jettonFixture();
  const result = verifyJettonNotificationTrace(trace, deposit, '0:' + '9'.repeat(64), canonicalizeAddress);
  assert.equal(result.verified, false);
});

test('rejects a Jetton notification when the transfer path or destination execution is invalid', () => {
  const { ownerJettonWallet, trace, deposit } = jettonFixture();
  trace.transactions[recipientHashBase64].out_msgs = [{ hash: '77'.repeat(32) }];
  assert.equal(verifyJettonNotificationTrace(trace, deposit, ownerJettonWallet, canonicalizeAddress).verified, false);
});

test('accepts only a finalized raw transfer with exact recipient, amount, memo and successful recipient transaction', () => {
  const { trace, deposit } = fixture();
  const result = verifyNativeGramTrace(trace, deposit, canonicalizeAddress);
  assert.equal(result.verified, true);
  assert.equal(result.senderTransactionHash, senderHash);
  assert.equal(result.recipientTransactionHash, recipientHash);
});

test('rejects a wrong recipient', () => {
  const { trace, deposit } = fixture();
  trace.transactions[senderHashBase64].out_msgs[0].destination = senderAddress;
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});

test('rejects a wrong amount', () => {
  const { trace, deposit } = fixture();
  trace.transactions[senderHashBase64].out_msgs[0].value = '1250000001';
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});

test('rejects a wrong memo', () => {
  const { trace, deposit } = fixture();
  trace.transactions[senderHashBase64].out_msgs[0].msg_data.body =
    beginCell().storeUint(0, 32).storeStringTail('OTHER-MEMO').endCell().toBoc().toString('base64');
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});

test('rejects bounced or unsuccessful recipient execution', () => {
  const { trace, deposit } = fixture();
  trace.transactions[recipientHashBase64].description.aborted = true;
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});

test('rejects incomplete or emulated traces', () => {
  const { trace, deposit } = fixture();
  trace.trace_state = 'pending';
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
  trace.trace_state = 'complete';
  trace.emulated = true;
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});

test('rejects a submitted hash that is not a transaction in this trace', () => {
  const { trace, deposit } = fixture();
  deposit.tx_hash = '44'.repeat(32);
  assert.equal(verifyNativeGramTrace(trace, deposit, canonicalizeAddress).verified, false);
});
