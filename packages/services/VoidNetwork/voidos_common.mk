PRODUCT_PACKAGES += \
    VoidNetwork \
    VoidOSLauncher \
    void_sanitizer \
    privapp-permissions-voidos.xml

PRODUCT_COPY_FILES += \
    packages/services/VoidNetwork/privapp-permissions-voidos.xml:$(TARGET_COPY_OUT_PRODUCT)/etc/permissions/privapp-permissions-voidos.xml
