import { generateKeypair, generateShiftedKeypair, signPoseidonShifted } from './utils';
import { buildEddsa } from 'circomlibjs';

const eddsa = await buildEddsa();

const originalKeypair = generateKeypair();
const { seed, pubKeyBigInt } = originalKeypair;
const seedBigInt = BigInt('0x'+seed);

// Shift public key by a multiple of 8
const shiftBase = 12345678912345n;
const shiftR = 8n * shiftBase;

console.log('Original public key: ', {pubKeyBigInt});

const shiftedKeypair = generateShiftedKeypair(seedBigInt, shiftR);
console.log('Shifted public key: ', {pubKeyBigInt: shiftedKeypair.pubKeyBigInt});

// Message to sign
const msg = 123n;
const msgBuffer = eddsa.babyJub.F.e(msg);

// Create signature with shifted key
const signature = signPoseidonShifted(seedBigInt, msg, shiftR);

// Verify signature with shifted key
console.log('verify signature 1: ', eddsa.verifyPoseidon(msgBuffer, signature, shiftedKeypair.pubKey) ? 'SUCCESS' : 'FAILED');

// ------------------------------------------------------------------------------------------------

// Create shifted public key from original public key
const multipliedPubkey = eddsa.babyJub.mulPointEscalar(originalKeypair.pubKey, shiftBase * 8n);

console.log('Multiplied public key: ', {pubKeyBigInt: [
    eddsa.babyJub.F.toObject(multipliedPubkey[0]),
    eddsa.babyJub.F.toObject(multipliedPubkey[1])
]});

// Verify signature with shifted public key
console.log('verify signature 2: ', eddsa.verifyPoseidon(msgBuffer, signature, multipliedPubkey) ? 'SUCCESS' : 'FAILED');