$(call inherit-product, packages/services/VoidNetwork/voidos_common.mk)

PRODUCT_PACKAGES += \
    voidos_dirs.rc

PRODUCT_COPY_FILES += \
    device/realme/RMX1805/voidos_dirs.rc:$(TARGET_COPY_OUT_PRODUCT)/etc/init/voidos_dirs.rc
