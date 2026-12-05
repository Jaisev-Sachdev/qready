import { ethers } from 'ethers';

export function newWallet() {
  return ethers.Wallet.createRandom();
}

export async function signHello(wallet) {
  return wallet.signMessage('hello');
}

export function fromKey(pk) {
  return new ethers.Wallet(pk);
}
