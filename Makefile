TARGET := iphone:clang:latest:12.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = LangEasyLexis

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = BBUnlock

BBUnlock_FILES = BBUnlock.m
BBUnlock_CFLAGS = -fobjc-arc
BBUnlock_FRAMEWORKS = Foundation UIKit

include $(THEOS_MAKE_PATH)/tweak.mk

# 装完自动重启 App，省得手动杀进程
after-install::
	install.exec "killall -9 LangEasyLexis || true"
