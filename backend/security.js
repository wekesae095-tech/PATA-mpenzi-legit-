import crypto from "node:crypto";
export function base32Encode(buffer){
 const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits=0,value=0,out="";
 for(const byte of buffer){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5}}
 if(bits)out+=alphabet[(value<<(5-bits))&31];return out;
}
function base32Decode(input){
 const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let bits=0,value=0;const out=[];
 for(const ch of input.replace(/=+$/,"").toUpperCase()){const n=alphabet.indexOf(ch);if(n<0)throw new Error("Invalid authenticator secret.");value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8}}
 return Buffer.from(out);
}
export function totpCode(secret,at=Date.now()){
 const counter=BigInt(Math.floor(at/30000)),msg=Buffer.alloc(8);msg.writeBigUInt64BE(counter);
 const digest=crypto.createHmac("sha1",base32Decode(secret)).update(msg).digest(),offset=digest[digest.length-1]&15;
 const binary=((digest[offset]&127)<<24)|((digest[offset+1]&255)<<16)|((digest[offset+2]&255)<<8)|(digest[offset+3]&255);
 return String(binary%1000000).padStart(6,"0");
}
export function verifyTotp(secret,code,at=Date.now()){
 if(!/^\\d{6}$/.test(String(code||"")))return false;
 const supplied=Buffer.from(String(code));for(const shift of [-30000,0,30000]){const expected=Buffer.from(totpCode(secret,at+shift));if(crypto.timingSafeEqual(supplied,expected))return true}return false;
}
