<?php

namespace SilverStripe\SessionManager\FormFields;

use SilverStripe\Forms\FormField;
use SilverStripe\Security\Member;
use SilverStripe\SessionManager\Models\LoginSession;
use SilverStripe\Model\ModelData;

class SessionManagerField extends FormField
{
    /**
     * @var string
     */
    private $titleLinkText = '';

    /**
     * @var string
     */
    private $titleLinkHref = '';

    /**
     * {@inheritDoc}
     *
     * @param string $name Field name
     * @param null|string|ModelData $title Field title
     * @param mixed $value Member ID to apply this field to
     * @param string $titleLinkText Title link text
     * @param string $titleLinkHref Title link href
     */
    public function __construct(
        string $name,
        $title = null,
        $value = null,
        string $titleLinkText = '',
        string $titleLinkHref = ''
    ) {
        parent::__construct($name, $title, $value);
        $this->titleLinkText = $titleLinkText;
        $this->titleLinkHref = $titleLinkHref;
    }

    /**
     * Returns the field titleLinkText.
     *
     * @return string
     */
    public function getTitleLinkText(): string
    {
        return $this->titleLinkText;
    }

    /**
     * Set the field titleLinkText.
     *
     * @param string $titleLinkText
     * @return $this
     */
    public function setTitleLinkText(string $titleLinkText)
    {
        $this->titleLinkText = $titleLinkText;
        return $this;
    }

    /**
     * Returns the field titleLinkHref.
     *
     * @return string
     */
    public function getTitleLinkHref(): string
    {
        return $this->titleLinkHref;
    }

    /**
     * Set the field titleLinkHref.
     *
     * @param string $titleLinkHref
     * @return $this
     */
    public function setTitleLinkHref(string $titleLinkHref)
    {
        $this->titleLinkHref = $titleLinkHref;
        return $this;
    }

    /**
     * The layout entry of the admin API: the member whose sessions the client lists through
     * session-manager/login-sessions. An empty answer leaves the field out, when the user may view none of them.
     */
    public function getApiLayoutEntry(Member $user): array
    {
        $member = Member::get()->setUseCache(true)->byID($this->value);
        if (!$member) {
            return [];
        }
        foreach (LoginSession::getCurrentSessions($member) as $loginSession) {
            if ($loginSession->canView($user)) {
                return ['member' => $member->ID];
            }
        }
        return [];
    }
}
