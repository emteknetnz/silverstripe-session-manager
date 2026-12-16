<?php

namespace SilverStripe\SessionManager\Tests\Api\LoginSessionsTest;

use SilverStripe\Core\Extension;
use SilverStripe\Dev\TestOnly;

class ViewEverySession extends Extension implements TestOnly
{
    private static bool $isOn = false;

    public static function setOn(bool $isOn): void
    {
        ViewEverySession::$isOn = $isOn;
    }

    public function canView($member = null): ?bool
    {
        return ViewEverySession::$isOn ? true : null;
    }
}
