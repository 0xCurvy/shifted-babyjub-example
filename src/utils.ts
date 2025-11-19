import { buildEddsa } from 'circomlibjs';
import { Scalar } from "ffjavascript";
import createBlakeHash from "blake-hash";
import { randomBytes } from "crypto";

const eddsa = await buildEddsa();

const seedToPrivateKey = (seed: bigint, r:bigint = 1n): bigint => {
    const sBuff = eddsa.pruneBuffer(createBlakeHash("blake512").update(Buffer.from(seed.toString(16), "hex")).digest());
    const s = (Scalar.fromRprLE(sBuff, 0, 32) * r);
    return s;
}

export const generateShiftedKeypair = (seed: bigint, r:bigint = 1n) => {
    const privateKey = seedToPrivateKey(seed, r);
    const pubKey = eddsa.babyJub.mulPointEscalar(eddsa.babyJub.Base8, Scalar.shr(privateKey, 3));
    const pubKeyX = eddsa.babyJub.F.toObject(pubKey[0]);
    const pubKeyY = eddsa.babyJub.F.toObject(pubKey[1]);
    return { s: privateKey, pubKey, pubKeyBigInt: [pubKeyX, pubKeyY] };
}

export const generateKeypair = () => {
    const privKeyHex = randomBytes(31).toString("hex");
    // const privKeyHex = '123000000000000000000001230000000000000000000000000000000123';
    const pubKey = eddsa.prv2pub(Buffer.from(privKeyHex, "hex"));
    const pubKeyX = eddsa.babyJub.F.toObject(pubKey[0]);
    const pubKeyY = eddsa.babyJub.F.toObject(pubKey[1]);
  
    return { seed: privKeyHex, pubKey, pubKeyBigInt: [pubKeyX, pubKeyY] };
};

export const signPoseidonShifted = (seed: bigint, msg: bigint, shiftR:bigint = 1n) => {
    const msgBuffer = eddsa.babyJub.F.e(msg);

    const F = eddsa.babyJub.F;
    const sBuff = eddsa.pruneBuffer(createBlakeHash("blake512").update(Buffer.from(seed.toString(16), "hex")).digest());
    const s = Scalar.fromRprLE(sBuff, 0, 32) * shiftR;

    const A = eddsa.babyJub.mulPointEscalar(eddsa.babyJub.Base8, Scalar.shr(s, 3));

    const composeBuff = new Uint8Array(32 + msgBuffer.length);
    composeBuff.set(sBuff.slice(32), 0);
    F.toRprLE(composeBuff, 32, msgBuffer);
    const rBuff = createBlakeHash("blake512").update(Buffer.from(composeBuff)).digest();
    let r = Scalar.mod(Scalar.fromRprLE(rBuff, 0, 64), eddsa.babyJub.subOrder);
    const R8 = eddsa.babyJub.mulPointEscalar(eddsa.babyJub.Base8, r);

    const hm = eddsa.poseidon([R8[0], R8[1], A[0], A[1], msgBuffer]);
    const hms = Scalar.e(eddsa.babyJub.F.toObject(hm));
    const S = Scalar.mod(
        Scalar.add(
            r,
            Scalar.mul(hms, s)
        ),
        eddsa.babyJub.subOrder
    )
    return {
        R8,
        S,
      };
}