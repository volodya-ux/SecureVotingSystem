// async function checkMetaMaskInstalled() {
//     if (typeof window.ethereum !== 'undefined') {
//         console.log('MetaMask is installed!');
//         return true;
//     }
//     console.log('MetaMask is not installed!');
//     return false;
// }

// async function connectMetaMask() {
//     if (!(await checkMetaMaskInstalled())) {
//         console.log('Please install MetaMask first.');
//         return;
//     }
//     try{
//         const accounts = await window.ethereum.request({method: 'eth_requestAccounts', params: []});
//         if(accounts && accounts.length > 0) {
//             const accountAddressInput = document.getElementById('account_address');
//             if(accountAddressInput) {
//                 accountAddressInput.value = accounts[0];
//                 console.log('Connected account: ',accounts[0]);
//             }
//         }
//         window.removeEventListener('accountsChanged', handleAccountChange);
//         window.ethereum.on('accountsChanged', handleAccountChange)
//     } catch(error) {
//         console.error('Error connection to metamask:',error)
//     }
// }

// function handleAccountChange(accounts) {
//     const accountAddressInput = document.getElementById('account_address');
//     if (!accountAddressInput) return;
//     if (accounts && accounts.length > 0) {
//         accountAddressInput.value = accounts[0];
//         console.log('Account changed to:', accounts[0]);
//     } else {
//         accountAddressInput.value = '';
//         console.log('No account connected');
//     }
// }

// if(document.readyState === 'loading') {
//     document.addEventListener('DOMContentLoaded', connectMetaMask);
// } else {
//     connectMetaMask();
// }

// async function checkMetaMaskInstalled() {
//   const isInstalled = typeof window.ethereum !== "undefined";
//   if (isInstalled) {
//     console.log("MetaMask is installed!");
//   } else {
//     console.log("MetaMask is not installed!");
//   }
//   return isInstalled;
// }

// // Handle account changes
// function handleAccountChange(accounts) {
//   const accountAddressInput = document.getElementById("account_address");
//   if (!accountAddressInput) return;
//   if (accounts && accounts.length > 0) {
//     accountAddressInput.value = accounts[0];
//     accountAddressInput.setAttribute("readonly", "true");
//     console.log("Account changed to:", accounts[0]);
//   } else {
//     accountAddressInput.value = "";
//     console.log("No account connected");
//   }
// }

// async function connectMetaMask() {
//   if (!(await checkMetaMaskInstalled())) {
//     console.log("Please install MetaMask first.");
//     return;
//   }
//   try {
//     const accounts = await window.ethereum.request({
//       method: "eth_requestAccounts",
//     });
//     if (accounts && accounts.length > 0) {
//       const accountAddressInput = document.getElementById("account_address");
//       if (accountAddressInput) {
//         accountAddressInput.value = accounts[0];
//         accountAddressInput.setAttribute("readonly", "true");
//         console.log("Connected account:", accounts[0]);
//       }
//     }

//     if (window.ethereum.removeListener) {
//       window.ethereum.removeListener("accountsChanged", handleAccountChange);
//     }
//     window.ethereum.on("accountsChanged", handleAccountChange);
//   } catch (error) {
//     console.error("Error connecting to MetaMask:", error);
//   }

// }

// function initializeMetaMask() {
//     connectMetaMask();
// }

// if (document.readyState === 'loading') {
//     document.addEventListener('DOMContentLoaded', initializeMetaMask);
// } else {
//     initializeMetaMask();
// }