==================================
Debug authentication on i.mx9
==================================

.. note::

   The debug authentication flow for i.MX platforms using SPSDK is described in detail in the application note available at the following link:
   `Secure Debug Enablement on ELE-based Platforms <https://docs.nxp.com/bundle/AN14579/page/topics/introduction.html>`_.

The following examples show how to enable secure debug with SPSDK and a Lauterbach debugger.
Choose the example that matches the AHAB container version used by your device.

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Example
     - Description
   * - :doc:`ahabv1_debug_authentication`
     - Secure debug enablement on i.MX devices that use AHAB container version 1, such as
       i.MX 91, i.MX 93 and i.MX 8ULP. Demonstrated on the i.MX 93 EVK.
   * - :doc:`ahabv2_debug_authentication`
     - Secure debug enablement on i.MX devices that use AHAB container version 2, such as
       i.MX 943, i.MX 952 and i.MX 95 (B0 and later). Demonstrated on the i.MX 95 EVK;
       requires the ``spsdk-pqc`` plugin.

.. toctree::
   :hidden:

   ahabv1_debug_authentication
   ahabv2_debug_authentication
