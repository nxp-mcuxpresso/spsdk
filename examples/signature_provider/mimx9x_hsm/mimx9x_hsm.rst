==========================================
HSM Signing Options for AHAB-based i.MX 9x
==========================================

This page provides an overview of the available signing flows for i.MX 9x
AHAB-based devices using SPSDK Signature Provider plugins.

.. list-table::
   :widths: 18 12 25 45

   * - **Signing method**
     - **Plugin**
     - **Provider**
     - **Best for**
   * - :doc:`Offline HSM <mimx9x_offline_hsm>`
     - ``offline-sp``
     - OpenSSL (or any external signing tool / HSM)
     - Air-gapped environments where the private key never leaves a secure machine
   * - :doc:`Online HSM <mimx9x_online_hsm>`
     - ``pkcs11``
     - PKCS#11 token (YubiKey)
     - Automated signing via a PKCS#11-compatible token or HSM
   * - :doc:`Keyfactor HSM <mimx9x_keyfactor_hsm>`
     - ``keyfactor``
     - Keyfactor SignServer
     - Automated signing via a remote Keyfactor SignServer over the network

.. toctree::
   :hidden:
   :maxdepth: 1

   mimx9x_offline_hsm
   mimx9x_online_hsm
   mimx9x_keyfactor_hsm

.. note::
  For a broader overview of offline and online HSM signing with SPSDK, see:
  `AN14785: Offline and Online HSM using SPSDK <https://docs.nxp.com/bundle/AN14785/page/topics/introduction.html>`_.
