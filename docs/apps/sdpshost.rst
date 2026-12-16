
=====================
User Guide - sdpshost
=====================

.. warning:: *sdpshost* is a prototype application and it is not tested. To be used at the user's own risk.

This user’s guide describes how to use *sdpshost* application.

----------------------------
USB transport note (HID/OCP)
----------------------------

For i.MX devices that expose multiple SDPS USB transport variants, *sdpshost*
autodetects the transport based on VID:PID and interface capabilities:

* USB HID path is used for legacy SDPS devices.
* USB OCP EP0 path is used for OCP recovery devices (for example i.MX943 ROM
  OCP interface with PID ``0x002D``).

During ROM phases with long DDR/OEI initialization, OCP FIFO readiness can be
temporarily delayed. Host polling is extended for i.MX943 and the OCP transfer
chunk size is adapted dynamically from runtime FIFO status.

----------------------
Command line interface
----------------------

.. click:: spsdk.apps.sdpshost:main
    :prog: sdpshost
    :nested: full
