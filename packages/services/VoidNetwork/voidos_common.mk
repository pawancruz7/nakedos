PRODUCT_PACKAGES += \
    VoidNetwork \
    VoidOSLauncher \
    privapp-permissions-voidos.xml

PRODUCT_COPY_FILES += \
    packages/services/VoidNetwork/privapp-permissions-voidos.xml:$(TARGET_COPY_OUT_PRODUCT)/etc/permissions/privapp-permissions-voidos.xml
